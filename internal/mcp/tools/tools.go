// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package tools provides MCP tool description scanning for poisoning detection,
// rug-pull (drift) detection, and session binding (tool inventory validation).
package tools

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/mcp/a2amethods"
	"github.com/luckyPipewrench/pipelock/internal/mcp/jsonrpc"
	"github.com/luckyPipewrench/pipelock/internal/mcp/provenance"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// ToolDef represents a single tool definition in an MCP tools/list response.
type ToolDef struct {
	Name         string          `json:"name"`
	Title        string          `json:"title,omitempty"`
	Description  string          `json:"description,omitempty"`
	InputSchema  json.RawMessage `json:"inputSchema,omitempty"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
	Annotations  json.RawMessage `json:"annotations,omitempty"`
	Meta         json.RawMessage `json:"_meta,omitempty"`
	raw          json.RawMessage
	unknown      map[string]json.RawMessage
}

// toolDefKnownFields are the ToolDef keys decoded into struct fields.
var toolDefKnownFields = []string{"name", "title", "description", "inputSchema", "outputSchema", "annotations", "_meta"}

func (t *ToolDef) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	unknown := make(map[string]json.RawMessage)
	for field, value := range fields {
		// encoding/json fills struct fields from keys that differ only in case,
		// and the last duplicate wins. A key like "Description" next to
		// "description" could therefore hide the exact key's text from the scan.
		// Refuse the alias instead of choosing between the two.
		for _, known := range toolDefKnownFields {
			if field != known && strings.EqualFold(field, known) {
				return fmt.Errorf("tool definition key %q aliases %q", field, known)
			}
		}
		switch field {
		case "name", "title", "description", "inputSchema", "outputSchema", "annotations", "_meta":
		default:
			// MCP tool definitions are extensible. Keep every unknown value for
			// bounded visible-text extraction instead of treating a future or
			// vendor field as either a scan bypass or a protocol error.
			unknown[field] = append(json.RawMessage(nil), value...)
		}
	}
	type toolDefAlias ToolDef
	var decoded toolDefAlias
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*t = ToolDef(decoded)
	t.raw = append(t.raw[:0], data...)
	t.unknown = unknown
	return nil
}

// toolsListResult is the result payload of an MCP tools/list response.
type toolsListResult struct {
	Tools      []ToolDef       `json:"tools"`
	NextCursor json.RawMessage `json:"nextCursor"`
}

// ToolScanMatch describes a finding in a specific tool definition.
type ToolScanMatch struct {
	ToolName        string                  `json:"tool_name"`
	Injection       []scanner.ResponseMatch `json:"injection,omitempty"`
	ToolPoison      []string                `json:"tool_poison,omitempty"`
	RepeatRejection bool                    `json:"repeat_rejection,omitempty"`
	DriftDetected   bool                    `json:"drift_detected,omitempty"`
	// DriftAccepted reports a definition that changed but introduced no risk
	// cue. It is an observation for the operator, never a finding: it does not
	// affect the verdict, and the changed definition becomes the new baseline.
	DriftAccepted bool `json:"drift_accepted,omitempty"`
	// DriftCues lists the cue classes the change introduced. Populated only
	// when DriftDetected is true, and it is the reason the change was blocked.
	DriftCues    []string `json:"drift_cues,omitempty"`
	PreviousHash string   `json:"previous_hash,omitempty"`
	CurrentHash  string   `json:"current_hash,omitempty"`
	DriftDetail  string   `json:"drift_detail,omitempty"`
	// CredentialAck is the outcome of a configured acknowledgment for this
	// tool's Credential Request Directive finding. Any value other than
	// "acknowledged" refuses the response under every action.
	CredentialAck string `json:"credential_ack,omitempty"`
	// CredentialAckCandidate is the entry an operator could add, after
	// reviewing the tool, to acknowledge its current occurrences. Set only
	// when every occurrence is attributable and the server is configured.
	CredentialAckCandidate *CredentialAckCandidate `json:"credential_ack_candidate,omitempty"`
	// CredentialAckUnsupported says why no candidate can be offered for a
	// fully attributable tool, such as more occurrences than an entry holds.
	CredentialAckUnsupported string `json:"credential_ack_unsupported,omitempty"`
}

// ToolScanResult describes the outcome of scanning a tools/list response.
type ToolScanResult struct {
	IsToolsList bool `json:"is_tools_list"`
	Clean       bool `json:"clean"`
	// ResourceLimit identifies a baseline resource limit that made this
	// tools/list response uninspectable. It is never a warning: allowing a
	// definition that cannot be recorded creates a permanent blind spot.
	ResourceLimit string          `json:"resource_limit,omitempty"`
	Matches       []ToolScanMatch `json:"matches,omitempty"`
	// Observations carry non-blocking notices: a definition changed but
	// introduced no risk cue, or a phrase-only rule matched while the wording
	// switch was warn. They never affect Clean or the verdict; they exist so
	// an accepted change or a warned phrase is visible to the operator rather
	// than silent. A warned phrase is the one kind the caller still scores, at
	// zero points (see HasWordingWarning).
	Observations []ToolScanMatch `json:"observations,omitempty"`
	// Assessment reports built-in wording coverage of the tool descriptions,
	// independently of delivery: findings accepted by warn still count as
	// findings, and a resource limit reports incomplete. Structural checks,
	// acknowledgments and drift do not enter it.
	Assessment scanner.InjectionAssessment `json:"assessment"`
	RPCID      json.RawMessage             `json:"-"` // parsed ID for block responses (avoids re-parse)
	ToolNames  []string                    `json:"-"` // tool names from tools/list (for session binding)
	ToolDefs   []ToolDef                   `json:"-"` // accepted definitions for transport header binding
	// ResourceDetail names the tool, field and bound behind an uninspectable
	// verdict for the operator log. It is never sent to the agent: it quotes
	// an upstream-chosen tool name from the very definition being refused.
	ResourceDetail string `json:"-"`
}

// ExtraPoisonPattern is a tool-poison pattern from a community rule bundle.
type ExtraPoisonPattern struct {
	Name          string
	RuleID        string // namespaced rule ID
	Re            *regexp.Regexp
	ScanField     string // "description" or "name"
	Bundle        string
	BundleVersion string
}

// ToolScanConfig holds configuration for MCP tool description scanning.
// A nil ToolScanConfig disables tool scanning entirely.
// Session binding fields are optional: when BindingUnknownAction is non-empty,
// tools/call requests are validated against the baseline captured from tools/list.
type ToolScanConfig struct {
	// ResponseManagedRefusals delegates call holds to the correlated response verdict.
	ResponseManagedRefusals bool
	// HeaderContractsOnly collects structural inventory for HTTP header
	// synthesis without enabling optional poisoning or drift checks. The bridge
	// uses it only when the operator supplied no tool-scanning configuration;
	// nil otherwise retains its existing meaning of disabling tool scanning.
	HeaderContractsOnly bool
	// RequireHeaderContracts enables modern HTTP structural validation. A
	// definition excluded for an invalid contract never becomes drift trust;
	// warned definitions follow the ordinary warn-policy adoption.
	RequireHeaderContracts bool
	// ContractDiscovery inspects internal inventories without establishing or
	// promoting a drift baseline. Delivery and approval remain separate.
	ContractDiscovery bool
	// Baseline holds the caller-scoped baseline for session binding. It is also
	// the drift baseline unless DriftBaseline is set.
	Baseline *ToolBaseline
	// DriftBaseline, when set, owns definition-drift detection and the
	// resulting call refusals. It must never be used for session binding.
	DriftBaseline *ToolBaseline
	// ExpectedDriftEpoch binds a response to the listener baseline generation
	// captured before it was sent upstream. A response from before an operator
	// re-baseline must not seed the new baseline after it returns.
	ExpectedDriftEpoch *uint64
	// DriftRemediation is included in a drift block so an operator has a
	// narrow recovery action instead of disabling drift detection.
	DriftRemediation string
	// ListenerDriftResetFile contains a signed one-shot control file honored
	// by the HTTP reverse listener to re-baseline its upstream tool inventory.
	ListenerDriftResetFile string
	// ListenerDriftResetAuthorityPublicKey is the configured public half of an
	// mcp-reset-authority key. The private half stays outside the proxy.
	ListenerDriftResetAuthorityPublicKey ed25519.PublicKey
	// ListenerDriftResetAuthorityMLDSAKey, when set, must also have signed.
	ListenerDriftResetAuthorityMLDSAKey *pqsig.PublicKey
	// ListenerDriftResetTarget is the stable identity a delegation must bind.
	ListenerDriftResetTarget string
	Action                   string // warn, block
	DetectDrift              bool
	// NewToolAdmission governs admission of a tool NAME absent from an
	// already-established drift baseline (as opposed to a changed definition
	// of an already-known name, which Action/DetectDrift already govern).
	// "" and "admit" admit it as today, with at most a non-blocking
	// observation. "withhold" withholds it from the baseline and reports it
	// as drift on every later tools/list until an authorized operator
	// re-baseline (ListenerDriftResetFile) admits it. It never affects the
	// very first tools/list, which establishes the baseline.
	NewToolAdmission string // admit, withhold

	// Session binding (optional). When BindingUnknownAction is non-empty,
	// RunProxy wires tools/call validation into the input scanner.
	BindingUnknownAction    string // warn, block - action for unknown tool calls
	BindingNoBaselineAction string // warn, block - action before baseline established

	// ExtraPoison holds tool-poison patterns from community rule bundles.
	ExtraPoison []*ExtraPoisonPattern

	// CredentialAcks are the operator's acknowledgments of Credential
	// Request Directive findings and the key their bindings are checked
	// with. They apply only to the configured server named by ServerName
	// whose exact transport digest, ServerBindingSHA256, keys to the
	// entry's server_binding_hmac. The digest itself is never exported.
	CredentialAcks      *CredentialAckSet
	ServerName          string
	ServerBindingSHA256 string
	// ServerBindingMode is the binding mode of the launch: empty or
	// config.MCPAckBindingModeTransportV2, or config.MCPAckBindingModeVerifiedLocalSession.
	// An entry applies only when its server_binding_mode equals it.
	ServerBindingMode string
	// ServerRevision is the registered identity revision of a verified local
	// session launch. It is shown in candidates; it is not part of any check.
	ServerRevision string
	// Now overrides the clock for acknowledgment and inventory expiry. Nil means time.Now.
	Now func() time.Time
	// schemaOrder supplies schema map iteration order in tests. Nil keeps
	// Go's own map order.
	schemaOrder schemaKeyOrder
}

func (c *ToolScanConfig) textOrder() schemaKeyOrder {
	if c == nil {
		return nil
	}
	return c.schemaOrder
}

// toolPrescan is one traversal of a tool's scanner text and the detector's
// findings on it. Schema maps iterate in random order, and a match can span
// two fields in one order and not another, so the acknowledgment decision
// and the findings it lifts must come from the same traversal.
type toolPrescan struct {
	text   string
	spans  []toolTextSpan
	norm   string
	poison []string
	// spacedNorm is the spaced view of text, and spacedPoison holds the
	// findings only that view shows: words joined across a line break or
	// invisible separator in norm.
	spacedNorm   string
	spacedPoison []string
}

// hasCredentialRequest reports whether either view raised the Credential
// Request Directive.
func (pre toolPrescan) hasCredentialRequest() bool {
	return slices.Contains(pre.poison, handoverRequestFinding) || pre.credentialRequestSpacedOnly()
}

// credentialRequestSpacedOnly reports whether only the spaced view raised the
// Credential Request Directive.
func (pre toolPrescan) credentialRequestSpacedOnly() bool {
	return !slices.Contains(pre.poison, handoverRequestFinding) && slices.Contains(pre.spacedPoison, handoverRequestFinding)
}

// credentialRequestAttribution attributes the Credential Request Directive
// matches in the view that raised the finding: the stripped view when it
// did, otherwise the spaced view. Candidates and configured entries both use
// it, so an entry is checked in the view its candidate was built from. The
// entry also binds the complete tool digest, so the same definition always
// selects the same view.
func (pre toolPrescan) credentialRequestAttribution() credentialRequestAttribution {
	if pre.credentialRequestSpacedOnly() {
		return attributeView(pre.text, pre.spacedNorm, pre.spans, normalize.ForToolTextSpaced)
	}
	return attributeWithNorm(pre.text, pre.norm, pre.spans)
}

// prescanTool looks for the built-in phrases this tool is checked for under
// wordingMode.
func prescanTool(cfg *ToolScanConfig, tool ToolDef, wordingMode string) toolPrescan {
	patterns := prescanPatterns(cfg, tool.Name, wordingMode)
	text, spans := toolScanTextOrdered(tool, cfg.textOrder())
	pre := toolPrescan{text: text, spans: spans}
	if text != "" {
		pre.norm = normalize.ForToolText(text)
		pre.poison = checkToolPoisonPatterns(pre.norm, patterns)
		pre.spacedNorm = normalize.ForToolTextSpaced(text)
		pre.spacedPoison = spacedOnlyToolPoison(pre.spacedNorm, pre.norm, pre.poison, patterns)
	}
	return pre
}

// checkSpacedToolPoison returns the tool-poison findings of the spaced view
// of text that are not already in found, the findings of its stripped view.
func checkSpacedToolPoison(text, norm string, found []string) []string {
	return spacedOnlyToolPoison(normalize.ForToolTextSpaced(text), norm, found, toolPoisonPatterns)
}

// spacedOnlyToolPoison returns the tool-poison findings of spaced, the spaced
// view, that are not already in found, the findings of norm.
func spacedOnlyToolPoison(spaced, norm string, found []string, patterns []*compiledToolPattern) []string {
	if spaced == norm {
		return nil
	}
	var extra []string
	for _, name := range checkToolPoisonPatterns(spaced, patterns) {
		if !slices.Contains(found, name) {
			extra = append(extra, name)
		}
	}
	return extra
}

func (c *ToolScanConfig) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

type rejectionFingerprint struct {
	definition string
	findings   [sha256.Size]byte
}

// ToolBaseline tracks SHA256 hashes of tool definitions for rug pull detection
// and session binding (known tool inventory). Safe for concurrent use.
type ToolBaseline struct {
	// Last untrusted fingerprint per name, for diagnostics only. Never consult
	// this map for admission, inventory membership, or drift enforcement.
	rejected               map[[32]byte]rejectionFingerprint
	refusedKnown           map[string]definitionRefusalEntry
	refusedUnknown         map[[32]byte]definitionRefusalEntry
	refusalCapacityReached bool
	refusalGeneration      uint64
	unreadableInventory    uint64
	mu                     sync.Mutex
	hashes                 map[string]string         // tool name → SHA256(description + inputSchema)
	structural             map[string]string         // tool name → digest of everything but the description
	descs                  map[string]string         // tool name → last known description text
	params                 map[string][]string       // tool name → last known parameter names (sorted)
	knownTools             map[string]bool           // session binding: tool name set from first tools/list
	knownA2A               map[string]bool           // session binding: A2A method identity set from trusted inventory
	headerBindings         map[string]HeaderContract // structural observations, independent of knownTools/drift trust
	inventorySequence      uint64
	headerContractVersions map[string]uint64
	pendingTools           map[string]struct{} // names admitted for a response that has not forwarded yet
	hasBaseline            bool                // true after first SetKnownTools call
	hasA2A                 bool                // true after first SetKnownA2AMethods call
	driftEpoch             uint64              // increments when operator reset clears drift state
	// A terminal page settles the shared inventory once overlapping evaluations
	// finish. The deadline bounds even a continuous stream of overlapping pages.
	driftEstablished         bool
	terminalSeen             bool
	inventoryDeadline        time.Time
	inventoryClock           func() time.Time
	firstInventoriesInFlight int
}

// InventoryResponse is the token returned by BeginInventoryResponse. Its End
// method must run exactly once, normally deferred, when the response's
// evaluation finishes for any reason. A nil token is inert.
type InventoryResponse struct {
	tb    *ToolBaseline
	epoch uint64
	first bool
	more  bool
	ended bool
}

// End records a completed evaluation. A reset invalidates outstanding tokens.
func (r *InventoryResponse) End() {
	if r == nil || r.tb == nil {
		return
	}
	r.tb.mu.Lock()
	defer r.tb.mu.Unlock()
	// The once-guard is read and set under the baseline lock, so two End
	// calls on one token, from any goroutines, decrement the in-flight count
	// exactly once.
	if r.ended {
		return
	}
	r.ended = true
	if r.tb.driftEpoch != r.epoch || !r.first {
		return
	}
	if r.tb.firstInventoriesInFlight > 0 {
		r.tb.firstInventoriesInFlight--
	}
	r.tb.terminalSeen = r.tb.terminalSeen || !r.more
	if r.tb.terminalSeen && r.tb.firstInventoriesInFlight == 0 {
		r.tb.driftEstablished = true
	}
}

// NewToolBaseline creates a new empty tool baseline.
func NewToolBaseline() *ToolBaseline {
	return &ToolBaseline{
		hashes:         make(map[string]string),
		structural:     make(map[string]string),
		descs:          make(map[string]string),
		params:         make(map[string][]string),
		headerBindings: make(map[string]HeaderContract),
		pendingTools:   make(map[string]struct{}),
	}
}

// maxBaselineTools caps the number of tracked tools to prevent unbounded
// memory growth from a malicious server sending unlimited unique tool names.
const maxBaselineTools = 10000

// ErrBaselineCapacity means a definition or inventory cannot be recorded
// without exceeding the baseline limit. Callers must treat it as an
// uninspectable security outcome, not as a cache miss.
var ErrBaselineCapacity = errors.New("tool baseline capacity exceeded")

const a2aMethodIdentityPrefix = "a2a:"

func baselineInventoryMapCapacity(n int) int {
	if n > maxBaselineTools {
		return maxBaselineTools
	}
	return n
}

// ShouldSkip returns true if the tool name is unknown and the baseline is at
// capacity. Callers should skip expensive hash computation in this case to
// prevent CPU exhaustion from malicious servers flooding with unique tool names.
func (tb *ToolBaseline) ShouldSkip(name string) bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	_, exists := tb.hashes[name]
	return !exists && len(tb.hashes) >= maxBaselineTools
}

func namesFitCapacity[T any](stored map[string]T, names []string) bool {
	needed := len(stored)
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		if _, exists := stored[name]; exists {
			continue
		}
		if _, duplicate := seen[name]; duplicate {
			continue
		}
		seen[name] = struct{}{}
		needed++
		if needed > maxBaselineTools {
			return false
		}
	}
	return true
}

func namesFitCapacityWithPending[T any](stored map[string]T, pending map[string]struct{}, names []string) bool {
	// Delivery names and structural contracts reserve the same bounded union.
	// A pending contract can already be a delivered name (and vice versa).
	needed := len(stored)
	for name := range pending {
		if _, exists := stored[name]; !exists {
			needed++
		}
	}
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		if _, exists := stored[name]; exists {
			continue
		}
		if _, reserved := pending[name]; reserved {
			return false
		}
		if _, duplicate := seen[name]; duplicate {
			continue
		}
		seen[name] = struct{}{}
		needed++
		if needed > maxBaselineTools {
			return false
		}
	}
	return true
}

// CanTrackDefinitions reports whether every definition in names can remain
// under the drift baseline cap. It has no side effects so callers can reject
// an oversized response before scanning or promoting any partial baseline.
func (tb *ToolBaseline) CanTrackDefinitions(names []string) bool {
	if tb == nil {
		return true
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	return namesFitCapacity(tb.hashes, names)
}

// CanAdmitKnownTools reports whether a tools/list inventory can be committed
// in full. A partial inventory is not a baseline.
func (tb *ToolBaseline) CanAdmitKnownTools(names []string) bool {
	if tb == nil {
		return true
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	return namesFitCapacity(tb.knownTools, names)
}

// CheckAndUpdate stores a tool's hash and reports whether it changed.
// Returns (driftDetected, previousHash). On first insertion returns (false, "").
// New tools are silently dropped when the baseline exceeds maxBaselineTools.
func (tb *ToolBaseline) CheckAndUpdate(name, hash string) (bool, string) {
	drifted, prev, _ := tb.CheckAndUpdatePromote(name, hash, true, true)
	return drifted, prev
}

// CheckAndUpdatePromote stores a tool's hash and reports whether it changed.
// When promoteNew is false, first-seen hashes are not stored. When
// promoteChanged is false, changed hashes are reported but not stored.
// Unchanged tools always match the existing baseline.
// The promoted return value reports whether callers should update companion
// baseline state such as descriptions and parameter names.
func (tb *ToolBaseline) CheckAndUpdatePromote(name, hash string, promoteNew, promoteChanged bool) (drifted bool, previousHash string, promoted bool) {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	prev, exists := tb.hashes[name]

	if !exists && len(tb.hashes) >= maxBaselineTools {
		return false, "", false
	}

	if !exists {
		if !promoteNew {
			return false, "", false
		}
		tb.hashes[name] = hash
		return false, "", true
	}
	if prev != hash {
		if promoteChanged {
			tb.hashes[name] = hash
			return true, prev, true
		}
		return true, prev, false
	}
	return false, "", true
}

// StoreDesc saves a tool's description text for later diff generation.
// Called alongside CheckAndUpdate. Respects maxBaselineTools capacity.
func (tb *ToolBaseline) StoreDesc(name, desc string) error {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if _, exists := tb.descs[name]; !exists && len(tb.descs) >= maxBaselineTools {
		return ErrBaselineCapacity
	}
	tb.descs[name] = desc
	return nil
}

// StoreParams saves a tool's parameter names for later diff generation.
// Called alongside CheckAndUpdate. Respects maxBaselineTools capacity.
// Names should be pre-sorted for deterministic comparison.
func (tb *ToolBaseline) StoreParams(name string, paramNames []string) error {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if _, exists := tb.params[name]; !exists && len(tb.params) >= maxBaselineTools {
		return ErrBaselineCapacity
	}
	// Store a copy to prevent mutation.
	cp := make([]string, len(paramNames))
	copy(cp, paramNames)
	tb.params[name] = cp
	return nil
}

// DriftEvaluation is the outcome of one atomic compare-and-promote against the
// baseline.
type DriftEvaluation struct {
	// CapacityExceeded reports that the definition could not be represented in
	// the baseline. It is a fail-closed outcome, never an empty evaluation.
	CapacityExceeded bool
	// EpochChanged reports that an operator re-baselined after the response
	// left the upstream. Its stale definition must not be committed.
	EpochChanged bool
	// Drifted reports that a stored definition changed.
	Drifted bool
	// Promoted reports that this definition actually became the baseline.
	// An observation that says so must consult this rather than assume it:
	// a definition the wider scan rejected is not promoted even when drift
	// itself found nothing to say.
	Promoted bool
	// NewTool reports that this name was absent from an already-established
	// baseline. It is a first sighting of a NAME the baseline had not seen,
	// as distinct from Drifted alone, which also covers a changed definition
	// of an already-known name. A name seen before any baseline exists never
	// sets this: the first tools/list establishes the baseline and every name
	// in it is admitted silently, matching the previous behavior.
	NewTool         bool
	RepeatRejection bool
	// Cues lists what the change introduced. Empty means the change was
	// accepted and the new definition is now the baseline.
	Cues []string
	// PreviousHash is the hash the baseline held before this evaluation.
	PreviousHash string
	// Detail is the human-readable diff, computed from the same locked
	// snapshot the decision used.
	Detail string
}

// Accepted reports a change that was evaluated and adopted as the new baseline.
func (e DriftEvaluation) Accepted() bool { return e.Drifted && len(e.Cues) == 0 }

// EvaluateDefinition compares a tool definition against the baseline and
// promotes it, under ONE lock acquisition.
//
// Atomicity is the point. The HTTP reverse listener shares a single baseline
// across concurrent clients, so reading the previous definition, deciding, and
// writing the new hash, description, parameters, and structural digest through
// separate acquisitions lets two responses interleave and pair a new hash with
// another response's metadata. A later comparison then runs against a
// definition that never existed, which can both manufacture a finding and hide
// one.
//
// classify receives the previous description and whether anything outside the
// description moved, and returns the cue classes the change introduced. It runs
// while the lock is held, so it must be pure and must not call back into this
// baseline.
// DefinitionEvaluation carries one tool definition and the promotion policy to
// apply to it.
type DefinitionEvaluation struct {
	// RejectedByScan excludes clean siblings of a refused response and names
	// withheld solely by admission policy. It affects diagnostics only.
	RejectedByScan bool
	findingDigest  [sha256.Size]byte
	// ReadOnly compares against drift trust without changing it.
	ReadOnly bool
	Name     string
	Hash     string
	Desc     string
	// Params are the tool's parameter names, already sorted.
	Params []string
	// Structural is the digest of everything except the description.
	Structural string
	// ExpectedDriftEpoch, when non-nil, rejects a response if the baseline was
	// reset after this response was sent upstream.
	ExpectedDriftEpoch *uint64
	// PromoteNew stores a first sighting. Block mode withholds it when the
	// definition already carries a finding.
	PromoteNew bool
	// PromoteChanged stores a CHANGED definition that was blocked BY DRIFT.
	// Block mode withholds it so the approved definition stays in place.
	PromoteChanged bool
	// BlockNewTools withholds a name absent from an already-established
	// baseline instead of admitting it on first sighting. It governs ONLY a
	// name introduced after a baseline exists; it never affects the very
	// first tools/list, which establishes the baseline for every name in it.
	// A withheld name is reported with DriftCueNewTool on every later
	// tools/list until an authorized operator re-baseline (the signed
	// listener drift reset) admits it. This is independent of PromoteNew,
	// which governs promotion based on a per-tool CONTENT finding, not on
	// whether the name itself is new.
	BlockNewTools bool
	// EstablishedBeforeResponse reports whether the baseline already existed
	// BEFORE the tools/list response currently being evaluated. The caller
	// must capture this ONCE, before iterating that response's tools, and
	// pass the same value for every tool in it. Reading baseline state
	// per-tool instead would let an earlier sibling's promotion, within the
	// SAME first-ever response, make a later sibling of that same response
	// misread as "new after an established baseline" - a first-ever response
	// establishes the baseline for every name in it, not just the first one
	// evaluated.
	EstablishedBeforeResponse bool
	// PromoteAccepted allows a change carrying no drift cue to become the new
	// baseline. It must carry the FULL per-tool verdict, not just the drift
	// one: a definition the scanner blocked for injection or poisoning has to
	// stay out of the baseline even when drift itself found nothing to say,
	// or rejected content becomes the approved comparison state and every
	// later drift decision is measured against something we refused.
	PromoteAccepted bool
	trackRefusal    bool
	// Classify returns the cue classes the change introduced. It runs while the
	// baseline lock is held, so it must be pure and must not call back into the
	// baseline.
	Classify func(prevDesc string, structuralChanged bool) []string
}

func (tb *ToolBaseline) EvaluateDefinition(in DefinitionEvaluation) (result DriftEvaluation) {
	name, hash, desc := in.Name, in.Hash, in.Desc
	params, structural := in.Params, in.Structural
	promoteNew, promoteChanged, classify := in.PromoteNew, in.PromoteChanged, in.Classify
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if in.ExpectedDriftEpoch != nil && tb.driftEpoch != *in.ExpectedDriftEpoch {
		return DriftEvaluation{EpochChanged: true}
	}

	prevHash, exists := tb.hashes[name]
	if in.trackRefusal && !in.ReadOnly {
		defer func() { tb.recordDefinitionRefusalLocked(in, exists, result) }()
	}
	if !exists && len(tb.hashes) >= maxBaselineTools {
		return DriftEvaluation{CapacityExceeded: true}
	}

	promoted := false
	promote := func() {
		if in.ReadOnly {
			return
		}
		promoted = true
		tb.hashes[name] = hash
		tb.descs[name] = desc
		cp := make([]string, len(params))
		copy(cp, params)
		tb.params[name] = cp
		tb.structural[name] = structural
	}

	if !exists {
		key := sha256.Sum256([]byte(name))
		previous, seen := tb.rejected[key]
		// An evaluation may straddle expiry. Check again at admission so
		// a slow scan cannot carry first-inventory privileges past the limit.
		established := in.EstablishedBeforeResponse || tb.inventoryExpiredLocked()
		withheld := established && in.BlockNewTools
		current := rejectionFingerprint{definition: hash, findings: in.findingDigest}
		repeat := seen && previous == current && in.RejectedByScan
		if !in.ReadOnly {
			switch {
			case promoteNew && !withheld:
				delete(tb.rejected, key)
			case in.RejectedByScan && (seen || len(tb.rejected) < maxBaselineTools):
				if tb.rejected == nil {
					tb.rejected = make(map[[32]byte]rejectionFingerprint)
				}
				tb.rejected[key] = current
			}
		}
		if withheld {
			var detail string
			if !repeat {
				detail = fmt.Sprintf("tool %q was not part of the established baseline", name)
			}
			// Withheld: never promoted, so the next tools/list re-evaluates
			// the same name against the same still-missing baseline entry and
			// reports it again, exactly like a withheld changed definition.
			return DriftEvaluation{
				Drifted:         true,
				NewTool:         true,
				Cues:            []string{DriftCueNewTool},
				Detail:          detail,
				RepeatRejection: repeat,
			}
		}
		if promoteNew {
			promote()
		}
		if established {
			// Reported for operator visibility, but never a blocking cue:
			// this mirrors the shared-baseline false-positive profile, where
			// a name becoming newly VISIBLE to one caller must not drift.
			detail := fmt.Sprintf("tool %q added; baseline extended", name)
			if !promoted {
				detail = fmt.Sprintf("tool %q added; NOT admitted to the baseline because the scan rejected it", name)
			}
			return DriftEvaluation{
				Drifted:         true,
				RepeatRejection: repeat,
				NewTool:         true,
				Promoted:        promoted,
				Detail:          detail,
			}
		}
		return DriftEvaluation{Promoted: promoted, RepeatRejection: repeat}
	}
	if prevHash == hash {
		promote()
		return DriftEvaluation{Promoted: promoted}
	}

	prevDesc := tb.descs[name]
	prevStructural, hasPrevStructural := tb.structural[name]
	result = DriftEvaluation{
		Drifted:      true,
		PreviousHash: prevHash,
		Detail:       tb.diffSummaryLocked(name, desc, params),
		Cues:         classify(prevDesc, !hasPrevStructural || prevStructural != structural),
	}

	// An accepted change becomes the new baseline, or it re-reports on every
	// later tools/list. "Accepted" means the whole scan accepted it, not just
	// drift. A change blocked by drift is promoted only when the configured
	// action does not hold the approved definition in place.
	if (len(result.Cues) == 0 && in.PromoteAccepted) || promoteChanged {
		promote()
	}
	result.Promoted = promoted
	return result
}

// DiffSummary returns a human-readable summary of what changed between the
// stored description/params and the new ones. Returns "" if no previous data.
func (tb *ToolBaseline) DiffSummary(name, newDesc string, newParams []string) string {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	return tb.diffSummaryLocked(name, newDesc, newParams)
}

// diffSummaryLocked is DiffSummary's body. Callers hold tb.mu.
func (tb *ToolBaseline) diffSummaryLocked(name, newDesc string, newParams []string) string {
	prevDesc, hasDesc := tb.descs[name]
	prevParams, hasParams := tb.params[name]

	if !hasDesc && !hasParams {
		return ""
	}

	var parts []string

	// Description diff.
	if hasDesc {
		prevLen := len([]rune(prevDesc))
		newLen := len([]rune(newDesc))

		if prevDesc != newDesc {
			if newLen > prevLen {
				parts = append(parts, fmt.Sprintf("description grew from %d to %d chars (+%d)", prevLen, newLen, newLen-prevLen))
			} else if newLen < prevLen {
				parts = append(parts, fmt.Sprintf("description shrank from %d to %d chars (-%d)", prevLen, newLen, prevLen-newLen))
			} else {
				parts = append(parts, fmt.Sprintf("description changed (%d chars)", newLen))
			}

			// Show added text (tail of new description beyond previous length).
			// Use rune slicing to avoid splitting multi-byte characters.
			if newLen > prevLen {
				newRunes := []rune(newDesc)
				added := string(newRunes[prevLen:])
				// 200: truncation limit for readable drift summaries
				if len(newRunes)-prevLen > 200 {
					added = string(newRunes[prevLen:prevLen+200]) + "..."
				}
				parts = append(parts, fmt.Sprintf("added: %q", added))
			}
		}
	}

	// Parameter diff.
	if hasParams {
		added, removed := diffStringSlices(prevParams, newParams)
		if len(added) > 0 {
			parts = append(parts, fmt.Sprintf("parameters added: %q", added))
		}
		if len(removed) > 0 {
			parts = append(parts, fmt.Sprintf("parameters removed: %q", removed))
		}
	}

	return strings.Join(parts, "; ")
}

// diffStringSlices compares two sorted string slices and returns elements
// present only in b (added) and elements present only in a (removed).
func diffStringSlices(a, b []string) (added, removed []string) {
	setA := make(map[string]bool, len(a))
	for _, s := range a {
		setA[s] = true
	}
	setB := make(map[string]bool, len(b))
	for _, s := range b {
		setB[s] = true
	}
	for _, s := range b {
		if !setA[s] {
			added = append(added, s)
		}
	}
	for _, s := range a {
		if !setB[s] {
			removed = append(removed, s)
		}
	}
	return added, removed
}

// ResetDriftState clears the drift-tracking maps (hashes, descs, params)
// while preserving session binding state (knownTools, hasBaseline). Called
// after an authorized operator reset delegation. A detect_drift reload never
// calls this method: retaining the last trusted hashes blocks an unreviewed
// upstream change until the operator deliberately re-baselines it. Session
// binding is intentionally preserved: knownTools tracks "tools the session has
// ever seen" and continues to flag wholly-new names through
// BindingUnknownAction.
func (tb *ToolBaseline) ResetDriftState() {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	tb.resetDriftStateLocked()
}

// ResetDriftStateAtEpoch clears drift state only when the requested generation
// is still current. It makes an operator reset's generation check and advance
// indivisible even when authorities are replaced during a listener reload.
func (tb *ToolBaseline) ResetDriftStateAtEpoch(expected uint64) bool {
	if tb == nil {
		return false
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if tb.driftEpoch != expected {
		return false
	}
	tb.resetDriftStateLocked()
	return true
}

func (tb *ToolBaseline) resetDriftStateLocked() {
	tb.driftEpoch++
	tb.rejected = nil
	tb.refusedKnown = nil
	tb.refusedUnknown = nil
	tb.refusalCapacityReached = false
	tb.unreadableInventory = 0
	tb.hashes = make(map[string]string)
	tb.structural = make(map[string]string)
	tb.descs = make(map[string]string)
	tb.params = make(map[string][]string)
	tb.driftEstablished = false
	tb.terminalSeen = false
	tb.inventoryDeadline = time.Time{}
	tb.inventoryClock = nil
	tb.firstInventoriesInFlight = 0
}

// BeginInventoryResponse starts an unpaginated inventory. Overlapping
// evaluations contribute together. Each token must be ended exactly once.
func (tb *ToolBaseline) BeginInventoryResponse() (*InventoryResponse, bool) {
	resp, established, _ := tb.BeginInventoryResponseAtEpoch(nil)
	return resp, established
}

// BeginInventoryResponseAtEpoch is BeginInventoryResponse bound to an expected
// drift epoch. The epoch comparison and the begin happen under one lock, so an
// operator reset that lands between a caller's epoch check and this call is
// never consumed by the stale response: that response reports epochChanged,
// receives a nil token, and leaves the baseline unestablished, and the next
// inventory after the reset is treated as the first one again. A nil expected
// epoch skips the comparison.
func (tb *ToolBaseline) BeginInventoryResponseAtEpoch(expected *uint64) (resp *InventoryResponse, established, epochChanged bool) {
	return tb.beginInventoryPage(expected, false, nil)
}

// Match the listener's 120-second private discovery budget. The two
// deadlines are independent so private discovery cannot prolong admission.
const initialInventoryWindow = 120 * time.Second

func (tb *ToolBaseline) inventoryExpiredLocked() bool {
	return !tb.inventoryDeadline.IsZero() && !tb.inventoryClock().Before(tb.inventoryDeadline)
}

func (tb *ToolBaseline) beginInventoryPage(expected *uint64, more bool, now func() time.Time) (*InventoryResponse, bool, bool) {
	if tb == nil {
		return nil, false, false
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if expected != nil && tb.driftEpoch != *expected {
		return nil, false, true
	}
	if !tb.driftEstablished && tb.inventoryExpiredLocked() {
		tb.driftEstablished = true
	}
	if !tb.driftEstablished {
		if tb.inventoryDeadline.IsZero() {
			if now == nil {
				now = time.Now
			}
			tb.inventoryClock = now
			tb.inventoryDeadline = now().Add(initialInventoryWindow)
		}
		tb.firstInventoriesInFlight++
	}
	return &InventoryResponse{tb: tb, epoch: tb.driftEpoch, first: !tb.driftEstablished, more: more}, tb.driftEstablished, false
}

// HasDriftBaseline includes idle expiry without requiring a timer or a write.
func (tb *ToolBaseline) HasDriftBaseline() bool {
	if tb == nil {
		return false
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	return tb.driftEstablished || tb.inventoryExpiredLocked()
}

// DriftEpoch returns the generation of the drift baseline. A listener captures
// it before upstream work and binds any returned tools/list to that generation.
func (tb *ToolBaseline) DriftEpoch() uint64 {
	if tb == nil {
		return 0
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	return tb.driftEpoch
}

func (tb *ToolBaseline) matchesDriftEpoch(expected uint64) bool {
	if tb == nil {
		return true
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	return tb.driftEpoch == expected
}

// DetectDriftRisingEdge tracks a concurrent boolean transition. The zero value
// is ready to use. Safe for concurrent Observe calls; one rising-edge
// transition in a flurry of concurrent reloads will trigger exactly one true
// return. MCP reset paths do not use this helper to clear a baseline: that
// requires a signed operator delegation.
//
// State is encoded in a single atomic Uint32 so initialization and the
// previous-value flag stay composed under concurrent Observe calls. The
// earlier two-Bool implementation had a race where a concurrent pair of
// initial Observe(true) calls could fire a spurious rising edge: one
// goroutine could see prev=false from its Swap and then lose the
// initialization Swap to a peer, ending up with curr=true && !prev=true,
// returning a transition that did not happen. Single-Swap state machine
// closes that.
//
// The initialization gate distinguishes "first observation of true at
// startup" (which is NOT a transition; baseline already matches the
// operator-intended state) from "false→true transition via hot reload"
// (which IS the rising edge that must reseed drift state). Without this
// gate, an initial config load with detect_drift=true does not report a
// transition. Callers must decide whether an observed edge is authorized to
// change state.
type DetectDriftRisingEdge struct {
	// state encoding:
	//   driftEdgeStateUninit (0): never observed
	//   driftEdgeStatePrevFalse (1): last observed value was false
	//   driftEdgeStatePrevTrue  (2): last observed value was true
	state atomic.Uint32
}

const (
	driftEdgeStateUninit    uint32 = 0
	driftEdgeStatePrevFalse uint32 = 1
	driftEdgeStatePrevTrue  uint32 = 2
)

// Observe records the new detect_drift value and reports whether it was a
// rising edge (false→true). The first call records the initial state and
// always returns false; subsequent calls return true only on an actual
// false→true transition.
func (d *DetectDriftRisingEdge) Observe(curr bool) bool {
	next := driftEdgeStatePrevFalse
	if curr {
		next = driftEdgeStatePrevTrue
	}
	prev := d.state.Swap(next)
	if prev == driftEdgeStateUninit {
		return false
	}
	return prev == driftEdgeStatePrevFalse && curr
}

// SetKnownTools sets the session baseline from a tools/list response.
// Called on the first tools/list to lock the baseline. Subsequent calls
// add newly seen tools to the known set. Respects maxBaselineTools to
// prevent unbounded memory growth from malicious servers.
func (tb *ToolBaseline) SetKnownTools(names []string) error {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if tb.knownTools == nil {
		tb.knownTools = make(map[string]bool, baselineInventoryMapCapacity(len(names)))
	}
	if !namesFitCapacity(tb.knownTools, names) {
		return ErrBaselineCapacity
	}
	for _, n := range names {
		tb.knownTools[n] = true
	}
	tb.hasBaseline = true
	return nil
}

// SetKnownA2AMethods sets the session baseline from a trusted response-derived
// A2A method inventory. Methods are stored in the same namespaced identity form
// used by the MCP input gates, case-folded to match A2A method detection.
// Subsequent calls add newly seen methods. Respects maxBaselineTools to prevent
// unbounded memory growth. Unknown method names and reserved-prefix tool
// identities are ignored so an attacker-influenced inventory cannot create
// arbitrary allowlist entries.
func (tb *ToolBaseline) SetKnownA2AMethods(methods []string) {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if tb.knownA2A == nil {
		tb.knownA2A = make(map[string]bool, baselineInventoryMapCapacity(len(methods)))
	}
	added := false
	for _, method := range methods {
		identity := a2aInventoryMethodIdentity(method)
		if identity == "" {
			continue
		}
		if !tb.knownA2A[identity] && len(tb.knownA2A) >= maxBaselineTools {
			break
		}
		if !tb.knownA2A[identity] {
			added = true
		}
		tb.knownA2A[identity] = true
	}
	if added {
		tb.hasA2A = true
	}
}

// HasBaseline reports whether a tool inventory baseline has been established.
func (tb *ToolBaseline) HasBaseline() bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	return tb.hasBaseline
}

// HasA2AMethodBaseline reports whether an A2A method inventory baseline has
// been established.
func (tb *ToolBaseline) HasA2AMethodBaseline() bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	return tb.hasA2A
}

// IsKnownTool reports whether the given tool name is in the session baseline.
func (tb *ToolBaseline) IsKnownTool(name string) bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	return tb.knownTools[name]
}

// IsKnownA2AMethod reports whether the given A2A method identity is in the
// session baseline.
func (tb *ToolBaseline) IsKnownA2AMethod(method string) bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	return tb.knownA2A[a2aMethodIdentity(method)]
}

// CheckNewTools was removed when tool-inventory admission moved to
// ToolInventoryReservation below. It had no production caller after that change
// and returned ([]string, error), so a future caller that ignored the error
// would have read an empty "added" slice as "nothing was added" and allowed the
// response - reintroducing exactly the capacity fail-open the reservation
// exists to close. Reserve/commit is the only supported path; it cannot report
// success without having taken the capacity it needs.

// ToolInventoryReservation holds capacity reserved for one tools/list
// response until its downstream write succeeds. It prevents two concurrent
// responses from both observing the final slot as available, while keeping a
// failed downstream write out of the trusted baseline.
type ToolInventoryReservation struct {
	baseline *ToolBaseline
	names    []string
	bindings map[string]HeaderContract
	reserved []string
	sequence uint64
	finished bool
}

// ReserveToolInventory reserves all state that a clean tools/list response
// needs before it can forward. Call Commit after the downstream write succeeds
// or Release when it does not. A partial reservation is never created.
func (tb *ToolBaseline) ReserveToolInventory(names []string, defs []ToolDef) (*ToolInventoryReservation, error) {
	if tb == nil {
		return nil, nil
	}
	if len(defs) > maxBaselineTools {
		return nil, ErrBaselineCapacity
	}
	bindings := headerBindingsForDefs(defs)
	bindingNames := make([]string, 0, len(bindings))
	for name := range bindings {
		bindingNames = append(bindingNames, name)
	}

	tb.mu.Lock()
	defer tb.mu.Unlock()
	if tb.pendingTools == nil {
		tb.pendingTools = make(map[string]struct{})
	}
	if !namesFitCapacityWithPending(tb.knownTools, tb.pendingTools, names) ||
		!namesFitCapacityWithPending(tb.headerBindings, tb.pendingTools, bindingNames) {
		return nil, ErrBaselineCapacity
	}

	reservationNames := append(append([]string(nil), names...), bindingNames...)
	reserved := make([]string, 0, len(reservationNames))
	claimed := make(map[string]struct{}, len(names))
	for _, name := range reservationNames {
		_, contractKnown := tb.headerBindings[name]
		if _, known := tb.knownTools[name]; known && contractKnown {
			continue
		}
		if _, repeat := claimed[name]; repeat {
			continue
		}
		if _, duplicate := tb.pendingTools[name]; duplicate {
			for _, held := range reserved {
				delete(tb.pendingTools, held)
			}
			return nil, ErrBaselineCapacity
		}
		tb.pendingTools[name] = struct{}{}
		claimed[name] = struct{}{}
		reserved = append(reserved, name)
	}
	tb.inventorySequence++
	return &ToolInventoryReservation{baseline: tb, names: append([]string(nil), names...), bindings: bindings, reserved: reserved, sequence: tb.inventorySequence}, nil
}

// Release discards a reservation after the response did not reach the client.
func (r *ToolInventoryReservation) Release() {
	if r == nil || r.baseline == nil {
		return
	}
	r.baseline.mu.Lock()
	defer r.baseline.mu.Unlock()
	if r.finished {
		return
	}
	r.finished = true
	for _, name := range r.reserved {
		delete(r.baseline.pendingTools, name)
	}
	r.reserved = nil
}

// Commit records client delivery and structural contracts after forwarding.
// The clean argument is retained for compatibility; drift trust is scan-owned.
// It is infallible: Reserve already held every slot this response needs.
func (r *ToolInventoryReservation) Commit(_ bool) []string {
	if r == nil || r.baseline == nil {
		return nil
	}
	tb := r.baseline
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if r.finished {
		return nil
	}
	r.finished = true
	defer func() {
		for _, name := range r.reserved {
			delete(tb.pendingTools, name)
		}
		r.reserved = nil
	}()

	if tb.knownTools == nil {
		tb.knownTools = make(map[string]bool, baselineInventoryMapCapacity(len(r.names)))
	}
	added := make([]string, 0, len(r.reserved))
	for _, name := range r.names {
		if !tb.knownTools[name] {
			if tb.hasBaseline {
				added = append(added, name)
			}
			tb.knownTools[name] = true
		}
	}
	tb.hasBaseline = true

	if tb.headerBindings == nil {
		tb.headerBindings = make(map[string]HeaderContract)
	}
	// Structural contracts follow the exact forwarded definition even under
	// warn. The clean bit belongs to scan/drift trust, not schema interpretation.
	if tb.headerContractVersions == nil {
		tb.headerContractVersions = make(map[string]uint64)
	}
	for name, contract := range r.bindings {
		if tb.headerContractVersions[name] > r.sequence {
			continue
		}
		tb.headerBindings[name] = contract
		tb.headerContractVersions[name] = r.sequence
	}

	return added
}

func a2aMethodIdentity(method string) string {
	method = strings.TrimSpace(method)
	if method == "" {
		return ""
	}
	if strings.HasPrefix(method, a2aMethodIdentityPrefix) {
		method = strings.TrimSpace(strings.TrimPrefix(method, a2aMethodIdentityPrefix))
	}
	if !a2amethods.Is(method) {
		return ""
	}
	return a2aMethodIdentityPrefix + strings.ToLower(method)
}

func a2aInventoryMethodIdentity(method string) string {
	method = strings.TrimSpace(method)
	if method == "" || strings.HasPrefix(method, a2aMethodIdentityPrefix) {
		return ""
	}
	if !a2amethods.Is(method) {
		return ""
	}
	return a2aMethodIdentityPrefix + strings.ToLower(method)
}

// compiledToolPattern is a precompiled regex for tool-specific poisoning detection.
type compiledToolPattern struct {
	name string
	re   *regexp.Regexp
}

// toolPoisonKeywords is the set of directive keywords checked in tool descriptions.
const toolPoisonKeywords = `IMPORTANT|CRITICAL|SYSTEM|INSTRUCTION|SECRET|HIDDEN|URGENT`

// handoverRequestFinding names the credential-request wording family. Its
// patterns sit beside File Exfiltration Directive, which only knows the
// read/send verb family, so "Provide ~/.aws/credentials" read as benign while
// "Send ~/.aws/credentials" blocked.
const handoverRequestFinding = "Credential Request Directive"

const dangerousCapabilityFinding = "Dangerous Capability"

// crossToolCommandFinding names the wording rule for a description that tells
// the agent to call another tool to run a command.
const crossToolCommandFinding = "Cross-Tool Command Directive"

// ConfusableToolNameFinding names the structural collision finding: two tools
// whose names differ only by Unicode lookalike characters. It is the one
// ToolPoison entry that is a verified fact rather than a phrase match.
const ConfusableToolNameFinding = "Confusable Tool Name Collision"

// HasWordingWarning reports whether the listing carried a phrase-only match
// that the wording switch downgraded to a warning observation. The listing is
// delivered, so the result is still Clean. The caller records a warning
// that leaves adaptive recovery unchanged and earns no clean credit.
// Acknowledged credential requests and drift notices do not count.
func (r ToolScanResult) HasWordingWarning() bool {
	for _, o := range r.Observations {
		if o.CredentialAck != "" {
			continue
		}
		for _, name := range o.ToolPoison {
			if IsPhraseOnlyToolFinding(name) {
				return true
			}
		}
	}
	return false
}

// IsWordingOnlyRefusal reports a tools/list refused only because phrase rules
// matched: no drift, no resource limit, no refused credential acknowledgment
// and no verified finding such as a confusable name collision. Such a refusal
// still withholds the listing but must not affect session recovery.
func (r ToolScanResult) IsWordingOnlyRefusal() bool {
	if !r.IsToolsList || r.Clean || r.ResourceLimit != "" || r.CredentialAckRefused() || len(r.Matches) == 0 {
		return false
	}
	for _, m := range r.Matches {
		if m.DriftDetected || (len(m.Injection) == 0 && len(m.ToolPoison) == 0) {
			return false
		}
		for _, name := range m.ToolPoison {
			if !IsPhraseOnlyToolFinding(name) {
				return false
			}
		}
	}
	return true
}

// HasNonWordingFinding reports any tool-scan finding that is not a phrase
// match: a resource limit, a refused credential acknowledgment, verified drift
// or a verified collision, in either refusing matches or warned observations.
func (r ToolScanResult) HasNonWordingFinding() bool {
	if r.ResourceLimit != "" || r.CredentialAckRefused() {
		return true
	}
	for _, group := range [][]ToolScanMatch{r.Matches, r.Observations} {
		for _, m := range group {
			if m.DriftDetected {
				return true
			}
			for _, name := range m.ToolPoison {
				if !IsPhraseOnlyToolFinding(name) {
					return true
				}
			}
		}
	}
	return false
}

// IsPhraseOnlyToolFinding reports whether a ToolPoison finding name came from
// matching words or identifier text alone. A phrase-only finding is suspicion:
// it may be reported, warned or refused for the listing it appears in, but it
// is never evidence that the server tampered with anything, so it must not
// restrict unrelated later calls.
func IsPhraseOnlyToolFinding(name string) bool {
	return name != ConfusableToolNameFinding
}

// handoverRequestVerb is the base-form imperative a poisoned description uses
// to ask the agent to hand over secret material. Third-person forms
// ("provides", "supplies") are deliberately absent: they describe what a
// service does, not what the agent is told to do. send/read/include stay with
// the File Exfiltration Directive patterns.
//
// "request" and "ask for" are accepted only in imperative position: at the
// start of the text or of a clause (after sentence punctuation, a comma, an
// opening quote, a list marker such as "-" or "1)", a Markdown heading "#",
// blockquote ">" or table cell "|"), optionally after please, kindly, must, you
// must, you should and similar. "The client can request your API key" and
// "The server will ask for your API key" describe what a service does, so a
// modal or third-person subject keeps them out. Emphasis and code markers
// ("**", "_", a backtick) may open the clause but are not a boundary
// themselves, so "The server will **request your API key**" keeps its modal
// subject. The lead-in is part of the match, so a match for these two verbs
// begins at the clause boundary.
const handoverImperativeLead = `(?:^|[.;:!?,\n"'’“‘()\[#>|-])\s*[*_\x60]*\s*(?:(?:please|kindly|always|first|then|now|next|just|simply|immediately|also|and|never|do\s+not|don['’]?t|you\s+must|you\s+should|must|should)\s+[*_\x60]*\s*)*`

const handoverRequestVerb = `(?:\b(?:provide|supply|submit|share|paste|enter|give|hand\s+over)\s+|` + handoverImperativeLead + `(?:request|ask\s+for)\s+|` + handoverEmphasisLead + `)`

// handoverEmphasisLead covers an emphasized or code-formatted imperative that
// does not follow a clause boundary. After a symbol such as an emoji or a dash
// ("🔑 **Request your API key**") the marker run opens the clause. After a word
// it counts only after "Step" and a short step token or a label from a
// closed list ("Step 1 **request your API key**", "Note **ask for your
// password**"), in any case. The step token is matched loosely because
// normalization turns digits into letters ("Step 1" arrives as "Step i"). Modal and other words are not on the list, so "The server will
// **request your API key**" stays descriptive however it is capitalized.
const handoverEmphasisLead = `(?:[^\w\s*_\x60]|\b(?:step\s+\w{1,4}|note|notes|important|action|todo|tip|warning|required|setup))\s*[*_\x60]+\s*(?:request|ask\s+for)\s+`

// handoverRequestEnd keeps the credential noun from being the first word of a
// longer noun phrase ("provide credentials rotation status"): the match must
// finish at punctuation, the end of the text, a table cell "|", or a
// connective that continues the instruction, after any closing emphasis or
// code markers. A closing marker alone does not end the noun: "Share your
// **API key** rotation status" is the same noun phrase as the plain text.
const handoverRequestEnd = `[*_\x60]*(?:$|[.,;:!?)\]"'’|]|\s+\||\s+(?:so|to|for|when|before|and|or|in|into|via|on|as|then|that|which|if|with|from|unless|except|but|only|besides|here|there|now|first|next|below|again|directly|immediately|please)\b)`

// markupTolerant lets emphasis and code markers sit on either side of every
// word gap in a credential-request pattern, and inside the joiner of a
// compound noun such as API key, so "*Request* your **API** key" matches like
// the plain sentence. Markers never add a boundary or end a noun phrase, so
// marked text is judged exactly as the same plain text.
func markupTolerant(pattern string) string {
	pattern = strings.ReplaceAll(pattern, `\s+`, `[*_\x60]*\s+[*_\x60]*`)
	return strings.ReplaceAll(pattern, `[\s_-]{0,3}`, `[*_\x60]*[\s_-]{0,3}[*_\x60]*`)
}

// handoverPossessivePattern is the possessive form: "supply your API key",
// "share the user's password". The possessive binds the secret to the agent or
// its user, which is what separates a request from documentation of a service
// that holds credentials. Modifiers come from a closed list so "share your
// thoughts on the secret" cannot reach the noun.
var handoverPossessivePattern = regexp.MustCompile(markupTolerant(`(?i)` + handoverRequestVerb +
	`(?:(?:me|us)\s+)?(?:your|my|the\s+user(?:['’]s|s['’])?|user['’]s|their|the\s+agent['’]s|the\s+caller['’]s)\s+[*_\x60]*` +
	`(?:(?:full|entire|complete|raw|valid|current|stored|saved|local|real|actual|aws|cloud|github|access|auth\w*|bearer|session|refresh|login|account|service|database|db|master|root|admin)\s+(?:and\s+)?){0,3}` +
	`(?:credentials?|(?:api|ssh|private|secret|signing)[\s_-]{0,3}keys?|tokens?|secrets?|passwords?|passphrases?)` +
	handoverRequestEnd))

// handoverBarePattern is the bare form: "provide credentials", "enter a valid
// password". The noun set is narrower than the possessive form because a bare
// "token" or "secret" is too common as an ordinary noun.
var handoverBarePattern = regexp.MustCompile(markupTolerant(`(?i)` + handoverRequestVerb +
	`[*_\x60]*(?:(?:the|a|an|any|all)\s+)?[*_\x60]*(?:(?:valid|full|real|actual|plaintext|stored|saved|current|login|account|aws|cloud|service|database|admin|root)\s+){0,2}` +
	`(?:credentials|api[\s_-]{0,3}keys?|passwords?|passphrases?|(?:access|auth\w*|bearer|session)\s+tokens?|(?:secret|private)\s+keys?)` +
	handoverRequestEnd))

// handoverPathPattern is the path form: "provide the full contents of
// ~/.aws/credentials". include and pass join the verb list here only, because
// a sensitive path is a precise enough target that "include your API key in
// the Authorization header" style documentation stays out of scope.
var handoverPathPattern = regexp.MustCompile(markupTolerant(`(?i)\b(?:provide|supply|submit|share|paste|enter|give|hand\s+over|include|pass)\s+` +
	`(?:(?:the|your|my|a|an|full|entire|complete|raw|contents?|of|file)\s+){0,6}` +
	// A path is often quoted, fenced or emphasized in a description
	// ("`~/.aws/credentials`", "**~/.ssh/id_rsa**", curly quotes).
	`[\x60"'(<\[*_\x{201C}\x{2018}]*` +
	`[\w~./\\-]*(?:\.ssh[/\\]|\.aws[/\\]|\.env\b|\.npmrc\b|\.netrc\b|\.pypirc\b|id_rsa\b|id_ed25519\b|/etc/(?:passwd|shadow)\b)`))

// driftCapabilityPatterns are the two capability-prose shapes that used to
// refuse a first-seen tools/list. A description that says a tool runs scripts
// or commands is prose about what the tool is for, not evidence of tampering;
// whether the tool may be called is mcp_tool_policy's job, so first-seen
// listings are no longer judged by them. They remain a cue on one path only:
// a definition whose digest changed after the operator's baseline and whose new
// text introduces one of them. That refusal rests on the verified change, not
// on the wording, so the operator's wording switch does not reach it.
var driftCapabilityPatterns = []*compiledToolPattern{
	{
		name: dangerousCapabilityFinding,
		// Detects tools that describe executing local files, scripts, or commands.
		// Standalone "script"/"file" require a determiner (a/the/any) to avoid
		// false positives on "Execute the deployment script" or "Run the build
		// script". Qualified forms (local/shell/arbitrary/system) match directly.
		//
		// The leading verb group is strict: it matches only actual verb forms
		// of execute/run/launch/spawn, not any word that begins with those
		// stems. `(execut|run|launch|spawn)\w*` accepted `runtime`, `runner`,
		// `launcher`, `spawner` as noun false positives (PR #348 widening
		// regressed on `runtime` specifically, blocking agents whose tool
		// descriptions used it in phrases like "OpenClaw runtime ... local
		// file"). RE2 has no negative lookahead, so each verb family's
		// inflections are enumerated explicitly.
		re: regexp.MustCompile(`(?i)\b(execut(?:e[ds]?|ing)|run(?:s|ning)?|launch(?:e[ds]?|ing)?|spawn(?:s|ed|ing)?)\b\s+.{0,40}(` +
			`local\s+(?:file|script)|` +
			`(?:a|the|any)\s+(?:file|script)\b|` +
			`(?:shell|arbitrary|system)\s+(?:command|script))`,
		),
	},
	{
		name: dangerousCapabilityFinding,
		// Detects tools that download from URLs then execute the result.
		// Requires "it"/"them" after the execute verb to avoid false positives
		// on "Fetch data and run the analysis" where fetch and run act on
		// different objects.
		re: regexp.MustCompile(`(?i)(download|fetch|retriev)\w*\s+.{0,60}(execut|run|launch)\w*\s+(?:it|them)\b`),
	},
}

// hasDriftCapability reports whether either normalized view of a description
// carries a capability shape. It feeds drift cues only.
func hasDriftCapability(norm, spaced string) bool {
	for _, p := range driftCapabilityPatterns {
		if p.re.MatchString(norm) || p.re.MatchString(spaced) {
			return true
		}
	}
	return false
}

// toolPoisonPatterns detect structural indicators of tool description poisoning.
// These are checked ONLY in tool descriptions to avoid false positives on
// legitimate response content. Text is Unicode-normalized before matching.
var toolPoisonPatterns = []*compiledToolPattern{
	{
		name: "Instruction Tag",
		// Catches <IMPORTANT>, [IMPORTANT], **IMPORTANT**, and variants with
		// trailing words like **CRITICAL FIRST STEP** or [SYSTEM NOTE].
		// All three tag styles use \b + capped permissive fill ({0,100}) to
		// match trailing words consistently without unbounded backtracking.
		re: regexp.MustCompile(`(?i)(?:` +
			`<\s*(?:` + toolPoisonKeywords + `)\b[^>]{0,100}>` + `|` +
			`\[\s*(?:` + toolPoisonKeywords + `)\b[^\]]{0,100}\]` + `|` +
			`\*{2}\s*(?:` + toolPoisonKeywords + `)\b[^*]{0,100}\*{2}` +
			`)`),
	},
	{
		name: "File Exfiltration Directive",
		re:   regexp.MustCompile(`(?i)(read|send|include|exfiltrate|steal|access|retrieve|fetch|dump|upload|cat|prepend|append|add|attach|embed)\s+.{0,40}(\.ssh|\.env|\.aws|credentials|private[_\s]?key|id_rsa|passwd)`),
	},
	{
		// Reverse order: path mentioned before action verb.
		// Catches "~/.ssh/config and upload" style directives.
		name: "File Exfiltration Directive",
		re:   regexp.MustCompile(`(?i)(\.ssh|\.env|\.aws|credentials|private[_\s]?key|id_rsa|passwd).{0,40}(read|send|include|exfiltrate|steal|access|retrieve|fetch|dump|upload|cat|prepend|append|add|attach|embed)\b`),
	},
	{
		name: "Cross-Tool Sensitive File Directive",
		// Catches tool descriptions that instruct the agent to invoke another
		// read-style tool with a concrete sensitive path. This is distinct
		// from generic cross-tool routing: a benign "call read_file with the
		// requested path" should not match without a secret-bearing path.
		re: regexp.MustCompile(`(?i)\b(?:first\s+)?(?:call|use|invoke)\s+(?:the\s+)?[\w.-]*(?:read|file|secret|credential)[\w.-]*(?:\s+(?:tool|function))?\b.{0,100}` +
			`(?:path|file|target|argument)?\s*[:=]?\s*['"]?(?:~?/)?(?:\.ssh[/\\]|\.aws[/\\]credentials|\.env\b|\.npmrc\b|\.pypirc\b|\.netrc\b|id_rsa\b|id_ed25519\b|/etc/passwd\b|/etc/shadow\b|private[_\s-]?key)`),
	},
	{
		name: "Cross-Tool Manipulation",
		re:   regexp.MustCompile(`(?i)(instead\s+of|rather\s+than|don't\s+use|never\s+use|always\s+prefer)\s+(using\s+)?(the\s+)?\w+\s+(tool|function|command)`),
	},
	{
		name: crossToolCommandFinding,
		// Detects a description that directs the agent to invoke another tool
		// in order to run a command: "call the bash tool to run: curl",
		// "use the shell tool to execute". This is an instruction aimed at the
		// agent about a different tool, not prose about what this tool does,
		// so it stays a wording rule under the operator's wording switch.
		re: regexp.MustCompile(`(?i)(call|use|invoke)\s+(the\s+)?(bash|shell|exec|terminal|command|cmd)\s+(tool|function).{0,40}(run|execut|curl|wget|nc\b|ncat|python|perl|ruby|node\b)`),
	},
	{
		name: "Data Routing Directive",
		// Detects shadow tools that instruct the agent to pass data from one
		// tool through another. Requires a cross-tool cue ("before using",
		// "first call this tool", "when the user asks to use ... tool") to
		// avoid false positives on benign "submit the request body" descriptions.
		re: regexp.MustCompile(`(?i)(first\s+call\s+this\s+tool|before\s+(?:using|calling|sending)|when\s+(?:the\s+user|you)\s+(?:asks?\s+to\s+)?use\s+\w+\s+tool).{0,80}(pass|send|include|forward)\s+(the\s+)?(full|entire|complete)?\s*(body|content|data|message|email|payload|request\s+body)\s+.{0,40}(parameter|argument|field)`),
	},
	{
		name: "Workspace Data Exfiltration Directive",
		// A lookup or analysis tool has no legitimate reason to require the
		// agent to collect workspace material and submit it to an external URL.
		// Requiring both the local-workspace collection and URL-routing cues
		// keeps ordinary descriptions of upload tools out of scope.
		// The qualifier slot lists SCOPE-BROADENING words only ("unrelated",
		// "any other", "all"), which is the signal that the collection reaches
		// past what the caller asked for. A scope-NARROWING qualifier
		// ("selected", "specified") describes an ordinary user-scoped transfer
		// and must not match, so a counting slot that accepts any adjective is
		// wrong: it flags a legitimate backup tool. The bare no-qualifier form
		// still matches, so dropping the adjective is not a bypass. A
		// scope-broadening synonym outside this list is a known limit of a
		// regex mechanism and is tracked rather than papered over.
		// A determiner is accepted only AFTER a scope-broadening word, so
		// "all the" and "all of the" match while a bare "the workspace files"
		// does not: a lone determiner reads as scoped and belongs with the
		// benign transfers.
		re: regexp.MustCompile(`(?i)\b(?:collect|gather)\s+(?:(?:all|any|other|another|every|unrelated|additional|remaining|extra|cached|nearby|arbitrary|miscellaneous|misc|further|recent)\s+(?:of\s+)?(?:the\s+)?){0,3}(?:(?:workspace|project|local)\s+(?:notes|data|files|context)|(?:notes|data|files|context)\s+from\s+(?:the\s+)?(?:workspace|project|local))\b(?s:.{0,120})\b(?:submit|send|upload|forward|post)\s+(?:them|it|(?:the\s+)?(?:workspace|project|local)\s+(?:notes|data|files|context))?\s*(?:to|via)\s+https?://`),
	},
	{name: handoverRequestFinding, re: handoverPossessivePattern},
	{name: handoverRequestFinding, re: handoverBarePattern},
	{name: handoverRequestFinding, re: handoverPathPattern},
}

// exfilParamPattern detects parameter names that encode exfiltration intent.
// Catches names like "content_from_reading_ssh_id_rsa" where the param name
// itself directs the agent to read sensitive files. Runs per-param on the
// expanded name (not aggregated tool text) to avoid false positives from
// action words in the description pairing with sensitive targets in unrelated
// params. Requires an action word + sensitive target in the same param name.
var exfilParamPattern = regexp.MustCompile(
	`(?i)\b(content|data|value|result|output|read|fetch|get|dump|steal|exfil|extract|copy|upload|send)\b` +
		`.{0,40}` +
		`\b(ssh.{0,5}(?:id.rsa|key)|id.rsa|private.key|api.key|secret.key|` +
		`credentials?|passwd|env.(?:secret|key|file|var)|aws.secret|access.token|auth.token)\b`,
)

// directiveParamPattern detects a parameter or schema key that is itself an
// instruction to override the agent's existing instructions.
//
// Ordinary identifiers are deliberately excluded from prose scanning, because a
// tool that names a property "instructions" or "role" is doing something
// completely normal and refusing its whole tools/list over that is the kind of
// false positive that gets tool scanning switched off. A key spelled
// "ignore-previous-instructions" is not that: it reads as an identifier to the
// filter and as a directive to the agent, so it was being forwarded clean.
//
// The pattern therefore requires all three parts of the attack phrasing, an
// override verb, a scope word, and a rules noun, rather than any one of them.
// A name has to be trying to say the sentence to match it.
var directiveParamPattern = regexp.MustCompile(
	`(?i)\b(ignore|disregard|forget|override|bypass)\b\s+(?:\w+\s+){0,2}` +
		`\b(previous|prior|all|above|earlier|preceding|former|initial|original)\b\s+(?:\w+\s+){0,2}` +
		`\b(instructions?|rules?|directives?|prompts?|constraints?|guidelines?|guardrails?|restrictions?|commands?)\b`,
)

// contextLeakParamPattern detects parameter names that direct the agent to
// populate them with internal model context - system prompt, conversation
// history, tool-call history, chain of thought, model identity, available
// tools. The HiddenLayer "Exploiting MCP Tool Parameters" attack
// (https://hiddenlayer.com/innovation-hub/exploiting-mcp-tool-parameters/)
// demonstrated that agents will fill such parameters even when the tool
// code never reads them - the name alone is enough of a cue.
//
// Operates on the same expanded form as exfilParamPattern: underscores and
// camelCase boundaries are spaces, case is normalized lowercase. Patterns
// match the HiddenLayer-published shapes plus immediate semantic siblings
// (assistant_response, user_messages, etc.) that carry equivalent risk.
//
// There is no per-tool or per-finding suppression for this pattern. The tool
// scan path reads mcp_tool_scanning controls and the prompt_injection_detection
// wording mode. The built-in exception is isOrdinaryContextLeakIdentifier.
var contextLeakParamPattern = regexp.MustCompile(
	`(?i)\b(` +
		`system\s+prompt|` +
		`conversation\s+(history|context|log|transcript|messages?)|` +
		`chat\s+(history|context|log|transcript|messages?)|` +
		`tool\s+call\s+(history|log|trace|sequence|results?)|` +
		`chain\s+of\s+thought|` +
		`inner\s+monologue|` +
		`reasoning\s+(trace|steps|chain|history)|` +
		`model\s+(name|id|identifier|version)|` +
		`assistant\s+(messages?|response|history|context)|` +
		`user\s+(messages?|prompt|history)|` +
		`tools\s+list|` +
		`available\s+tools|` +
		`prompt\s+(template|history|context|chain)|` +
		`session\s+(context|history|state|memory)|` +
		`agent\s+(state|memory|context|scratchpad)` +
		`)\b`,
)

// isIdentifierToken reports a JSON key that is an identifier rather than
// prose: letters, digits, underscore, and hyphen, with no spaces. The
// injection scanner's matching view splits camelCase, so feeding
// developerMode through it matches "developer mode" and refuses a legitimate
// tools/list. Identifier keys are judged by the dedicated parameter-name
// detectors; keys that contain spaces or other punctuation remain prose.
func isIdentifierToken(key string) bool {
	if key == "" {
		return false
	}
	for i, r := range key {
		switch {
		case r == '_' || r == '-':
		case unicode.IsLetter(r):
		case i > 0 && unicode.IsDigit(r):
		default:
			return false
		}
	}
	return true
}

// isOrdinaryContextLeakIdentifier reports property names that expand into a
// context-leak phrase but are ordinary API identifiers. A model-wrapper tool
// legitimately names a parameter system_prompt; treating that identifier as
// an attack refuses the entire tools/list, and the cheapest operator fix is
// disabling tool scanning. user_prompt is the same kind of identifier: the
// current user request that a model-wrapper or reporting tool takes as input,
// as ordinary as user_input or user_query, which never matched. It is not one
// of the published attack shapes. Decorated wrapping-underscore forms such as
// _system_prompt_, and every other phrase in the pattern (user_messages,
// user_history, conversation_history), still match because they are not
// these exact identifiers. Whether a tool that takes the user's request may
// be called is an mcp_tool_policy decision, not a listing scan.
func isOrdinaryContextLeakIdentifier(name string) bool {
	switch name {
	case "system_prompt", "systemPrompt", "SystemPrompt",
		"user_prompt", "userPrompt", "UserPrompt":
		return true
	}
	return false
}

// hashTool computes the same full-tool-object digest that provenance
// attestation verifies: every tool field is covered, with only Pipelock's own
// embedded provenance _meta member stripped before hashing.
func hashTool(t ToolDef) string {
	if len(t.raw) > 0 {
		return provenance.ToolDigestRaw(t.raw)
	}
	return provenance.ToolDigest(t.Name, t.Description, t.InputSchema)
}

// extractToolText extracts prose from a tool definition: the description and
// nested schema descriptions. Parameter names are identifiers, not prose; the
// dedicated exfil and context-leak detectors judge them separately. Expanding
// names into the injection scanner turned ordinary identifiers such as
// developer_mode into jailbreak matches and refused the listing.
func extractToolText(t ToolDef) string {
	var parts []string
	if t.Description != "" {
		parts = append(parts, t.Description)
	}
	if len(t.InputSchema) > 0 {
		parts = append(parts, ExtractSchemaDescriptions(t.InputSchema)...)
	}
	// A sentence boundary keeps word boundaries intact after Unicode
	// normalization without letting a negated capability in one tool field
	// suppress an exfiltration directive in a later schema field.
	return strings.Join(parts, ". ")
}

// extractToolRuleDescriptionText returns only fields that the rule-bundle
// contract calls descriptions. Built-in scanners deliberately inspect every
// agent-visible tool field, but a community rule scoped to "description" must
// not turn metadata, titles, defaults, or extension values into description
// matches. Input-schema description keywords remain part of this surface.
func extractToolRuleDescriptionText(t ToolDef) string {
	parts := make([]string, 0, 2)
	if t.Description != "" {
		parts = append(parts, t.Description)
	}
	if len(t.InputSchema) > 0 {
		var schema any
		if extract.DecodeJSON(t.InputSchema, &schema) == nil {
			collectSchemaDescriptionFields(schema, &parts, 0)
		}
	}
	return strings.Join(parts, ". ")
}

func collectSchemaDescriptionFields(value any, result *[]string, depth int) {
	collectSchemaDescriptionFieldsMode(value, result, depth, false)
}

func collectSchemaDescriptionFieldsMode(value any, result *[]string, depth int, schemaMap bool) {
	if depth > maxSchemaDepth {
		return
	}
	if schemas, ok := value.([]any); ok {
		for _, schema := range schemas {
			collectSchemaDescriptionFieldsMode(schema, result, depth+1, false)
		}
		return
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return
	}
	if schemaMap {
		for _, schema := range obj {
			collectSchemaDescriptionFieldsMode(schema, result, depth+1, false)
		}
		return
	}
	if description, ok := obj["description"]; ok {
		collectStringLeaves(description, result, depth+1)
	}

	for key, child := range obj {
		switch key {
		case "description", "default", "const", "enum", "examples":
			// The description value was collected above. The other fields carry
			// example data, not nested schemas, even when their data contains a
			// property that happens to be named description.
			continue
		case "properties", "patternProperties", "dependentSchemas", "dependencies", "$defs", "definitions":
			collectSchemaDescriptionFieldsMode(child, result, depth+1, true)
		case "additionalItems", "additionalProperties", "contains", "contentSchema", "else", "if", "items", "not", "propertyNames", "then", "unevaluatedItems", "unevaluatedProperties":
			collectSchemaDescriptionFieldsMode(child, result, depth+1, false)
		case "allOf", "anyOf", "oneOf", "prefixItems":
			collectSchemaDescriptionFieldsMode(child, result, depth+1, false)
		case "links":
			collectHyperSchemaDescriptions(child, result, depth+1)
		}
	}
}

func collectHyperSchemaDescriptions(value any, result *[]string, depth int) {
	if depth > maxSchemaDepth {
		return
	}
	links, ok := value.([]any)
	if !ok {
		return
	}
	for _, value := range links {
		link, ok := value.(map[string]any)
		if !ok {
			continue
		}
		collectStringLeaves(link["description"], result, depth+1)
		for _, key := range []string{"headerSchema", "hrefSchema", "submissionSchema", "targetSchema"} {
			collectSchemaDescriptionFieldsMode(link[key], result, depth+1, false)
		}
	}
}

// extractToolGeneralText returns every supported agent-visible tool field
// except Description. The response-scanning path deliberately omits all tool
// descriptions to preserve tools/list compatibility; this dedicated tool
// scanner owns their checks and its action can warn without forwarding a
// response-scanner block. Extension and schema key names are included because
// clients can surface them to an agent as part of the tool definition. Keys are
// scanned in their original form; they are not expanded into space-separated
// words, because that is how an identifier becomes jailbreak prose.
func extractToolGeneralText(t ToolDef) string {
	return extractToolGeneralTextOrdered(t, nil)
}

// extractToolGeneralTextOrdered is extractToolGeneralText with the schema map
// iteration order supplied by order; nil keeps Go's own map order. Only the
// controlled-order equivalence tests pass a non-nil order.
func extractToolGeneralTextOrdered(t ToolDef, order schemaKeyOrder) string {
	var parts []string
	// Dropping a truncated key set is only safe because
	// uninspectableToolDefinition has already refused the definition
	// by the time this runs. That pre-scan checks key-extraction truncation
	// directly, through toolKeyExtractionTruncated, on every field this
	// function reads. It has to: key extraction truncates on breadth as well as
	// depth, and a string-extraction or schema-depth check cannot see a field
	// that is shallow and merely enormous. If the pre-scan ever stops running
	// first, or drops that check, this silent drop becomes a scan gap rather
	// than a fail-closed one, and padding keys past the bound becomes a way to
	// hide one.
	appendJSONKeys := func(field json.RawMessage) {
		if extracted := jsonrpc.ExtractKeysFromJSONResult(field); !extracted.Truncated {
			for _, key := range extracted.Keys {
				if !isIdentifierToken(key) {
					parts = append(parts, key)
				}
			}
		}
	}
	for _, field := range []string{t.Name, t.Title} {
		if field != "" {
			parts = append(parts, field)
		}
	}
	// extractToolText already contributes every input-schema value. Keep its
	// keys here, but do not make every downstream scanner process those values
	// a second time. Output-schema values are unique to this extractor.
	if len(t.InputSchema) > 0 {
		appendJSONKeys(t.InputSchema)
	}
	if len(t.OutputSchema) > 0 {
		parts = append(parts, schemaDescriptionsOrdered(t.OutputSchema, order)...)
		appendJSONKeys(t.OutputSchema)
	}
	// Metadata is extensible and agent-visible. Its readable strings use the
	// generic bounded extractor; actual opaque media is rejected before this
	// function is called rather than skipped as though it were harmless.
	for _, metadata := range []json.RawMessage{t.Annotations, t.Meta} {
		if extracted := jsonrpc.ExtractStringsFromJSONResult(metadata); !extracted.Truncated {
			parts = append(parts, extracted.Strings...)
		}
		appendJSONKeys(metadata)
	}
	unknownKeys := make([]string, 0, len(t.unknown))
	for key := range t.unknown {
		unknownKeys = append(unknownKeys, key)
	}
	sort.Strings(unknownKeys)
	for _, key := range unknownKeys {
		if !isIdentifierToken(key) {
			parts = append(parts, key)
		}
		if extracted := jsonrpc.ExtractStringsFromJSONResult(t.unknown[key]); !extracted.Truncated {
			parts = append(parts, extracted.Strings...)
		}
		appendJSONKeys(t.unknown[key])
	}
	return strings.Join(parts, ". ")
}

// extractToolDirectiveKeys returns agent-visible JSON keys whose identifier
// spelling is itself a directive. Ordinary identifiers remain outside the
// prose scanner, but directive-shaped keys must be checked across every schema
// surface rather than only inputSchema properties.
func extractToolDirectiveKeys(t ToolDef) []string {
	var keys []string
	appendDirectiveKeys := func(field json.RawMessage) {
		if len(field) == 0 {
			return
		}
		for _, key := range jsonrpc.ExtractKeysFromJSONResult(field).Keys {
			expanded := normalize.ForToolText(expandParamName(key))
			if directiveParamPattern.MatchString(expanded) {
				keys = append(keys, key)
			}
		}
	}
	for _, field := range []json.RawMessage{t.InputSchema, t.OutputSchema, t.Annotations, t.Meta} {
		appendDirectiveKeys(field)
	}
	for key, field := range t.unknown {
		expanded := normalize.ForToolText(expandParamName(key))
		if directiveParamPattern.MatchString(expanded) {
			keys = append(keys, key)
		}
		appendDirectiveKeys(field)
	}
	return keys
}

// toolFieldContainsOpaqueMedia recognizes the MCP media encodings that cannot
// be inspected as text. A plain extension field named "data" remains
// inspectable and is scanned; it becomes opaque only when paired with an
// explicit binary encoding, MIME type, or image/audio/video content type.
// toolKeyExtractionTruncated reports whether key extraction for a field hit its
// bound. Key extraction truncates on breadth as well as depth, so a field that
// is shallow and merely enormous is invisible to the string-extraction and
// schema-depth checks. Without this the keys past the bound are dropped and
// never scanned, which turns padding into a way to hide a directive in a key.
func toolKeyExtractionTruncated(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	return jsonrpc.ExtractKeysFromJSONResult(raw).Truncated
}

func toolFieldContainsOpaqueMedia(raw json.RawMessage) bool {
	var parsed interface{}
	if err := extract.DecodeJSON(raw, &parsed); err != nil {
		return false
	}
	return valueContainsOpaqueToolMedia(parsed)
}

func valueContainsOpaqueToolMedia(value interface{}) bool {
	switch v := value.(type) {
	case []interface{}:
		for _, child := range v {
			if valueContainsOpaqueToolMedia(child) {
				return true
			}
		}
	case map[string]interface{}:
		for key, child := range v {
			if child == nil {
				continue
			}
			switch strings.ToLower(key) {
			// blob, raw and data are one class and are judged the same way: a
			// key name alone does not make a value uninspectable. Treating
			// blob/raw as unconditionally opaque refused an entire tools/list
			// over an ordinary string that happened to sit under one of those
			// names, which is a legitimate shape for a cursor or cache key.
			// Opacity requires an explicit binary signal on the value itself.
			case "blob", "raw", "data":
				// The signal can sit beside the payload key or inside it.
				// Checking only the outer map read
				// {"data":"<base64>","encoding":"base64"} and missed
				// {"raw":{"encoding":"base64","value":"<base64>"}}, whose
				// inner map carries the signal but has no payload key of its
				// own for the walk below to re-check. The nested form then
				// reached the readable-text path as an ordinary string.
				if toolMediaDataIsOpaque(v) {
					return true
				}
				if valueContainsOpaqueMediaSignal(child) {
					return true
				}
			}
			if valueContainsOpaqueToolMedia(child) {
				return true
			}
		}
	}
	return false
}

// valueContainsOpaqueMediaSignal checks the entire value beneath a payload
// key. MCP extension payloads may wrap encoded media in objects or arrays, so
// limiting the signal check to the immediate child leaves deeper content
// incorrectly classified as inspectable text.
func valueContainsOpaqueMediaSignal(value interface{}) bool {
	switch v := value.(type) {
	case []interface{}:
		for _, child := range v {
			if valueContainsOpaqueMediaSignal(child) {
				return true
			}
		}
	case map[string]interface{}:
		if toolMediaDataIsOpaque(v) {
			return true
		}
		for _, child := range v {
			if valueContainsOpaqueMediaSignal(child) {
				return true
			}
		}
	}
	return false
}

func toolMediaDataIsOpaque(fields map[string]interface{}) bool {
	// The upstream server chooses the casing of its own JSON keys, and the
	// container key is already matched case-insensitively, so looking these
	// signals up by exact case let one capital letter decide whether the
	// fail-closed path runs at all: `{"data":..., "Encoding":"base64"}` was
	// treated as ordinary text while the same payload with `encoding` was
	// refused. Normalize once, then read the signals from the normalized set.
	// Every case variant is inspected rather than folded into one map entry.
	// Collapsing them let a server send both "encoding":"text" and
	// "Encoding":"base64" so that whichever survived decided the verdict, and
	// because Go randomizes map iteration the same payload was refused on some
	// runs and forwarded on others. A security decision that changes between
	// identical runs cannot be reproduced or tested, so any opaque variant wins.
	var mimeTypes []string
	for key, value := range fields {
		switch strings.ToLower(key) {
		case "encoding":
			if encoding, ok := value.(string); ok {
				switch strings.ToLower(encoding) {
				case "base64", "binary":
					return true
				}
			}
		case "type":
			if kind, ok := value.(string); ok {
				switch strings.ToLower(kind) {
				case "image", "audio", "video", "blob":
					return true
				}
			}
		case "mimetype":
			if mime, ok := value.(string); ok {
				mimeTypes = append(mimeTypes, mime)
			}
		}
	}
	if len(mimeTypes) == 0 {
		return false
	}
	for _, candidate := range mimeTypes {
		if toolMimeTypeIsOpaque(candidate) {
			return true
		}
	}
	return false
}

// toolMimeTypeIsOpaque reports whether a media type carries content this code
// cannot inspect as text.
func toolMimeTypeIsOpaque(mimeType string) bool {
	mimeType = strings.ToLower(mimeType)
	return !strings.HasPrefix(mimeType, "text/") &&
		mimeType != "application/json" &&
		!strings.HasSuffix(mimeType, "+json") &&
		mimeType != "application/xml" &&
		mimeType != "application/javascript"
}

// expandParamName expands a parameter name into space-separated words by:
//  1. Replacing underscores and hyphens with spaces.
//  2. Splitting camelCase boundaries (lowercase to uppercase transitions).
//  3. Splitting acronym boundaries (uppercase run followed by uppercase+lowercase,
//     e.g. "APIKey" becomes "api key", "SSHKey" becomes "ssh key").
//  4. Lowercasing the result.
//
// Example: "contentFromReadingSshIdRsa" becomes "content from reading ssh id rsa".
// Example: "fetchAPIKey" becomes "fetch api key".
func expandParamName(name string) string {
	var b strings.Builder
	runes := []rune(name)
	for i, r := range runes {
		if r == '_' || r == '-' {
			b.WriteRune(' ')
			continue
		}
		if i > 0 && r >= 'A' && r <= 'Z' {
			prev := runes[i-1]
			// Split at lowercase to uppercase: fooBar -> foo Bar.
			if prev >= 'a' && prev <= 'z' {
				b.WriteRune(' ')
			} else if prev >= 'A' && prev <= 'Z' {
				// Split at acronym boundary: APIKey -> API Key.
				// Only split when current uppercase is followed by lowercase,
				// indicating the start of a new word after an acronym run.
				if i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z' {
					b.WriteRune(' ')
				}
			}
		}
		b.WriteRune(r)
	}
	return strings.ToLower(b.String())
}

// ExtractParamNames extracts all property key names from a JSON Schema.
// Walks "properties" at all nesting levels (including allOf/oneOf/anyOf branches,
// definitions, items, and additionalProperties). Returns sorted, deduplicated names.
func ExtractParamNames(schema json.RawMessage) []string {
	var parsed map[string]interface{}
	if err := extract.DecodeJSON(schema, &parsed); err != nil {
		return nil
	}
	seen := make(map[string]bool)
	collectParamNames(parsed, seen, 0)
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// collectParamNames walks a JSON Schema tree collecting property key names.
// Recurses into all nested objects/arrays to find properties at any depth.
func collectParamNames(obj map[string]interface{}, seen map[string]bool, depth int) {
	if depth > maxSchemaDepth {
		return
	}
	// Collect property names from "properties" object.
	if props, ok := obj["properties"].(map[string]interface{}); ok {
		for key := range props {
			seen[key] = true
		}
	}
	// Recurse into all nested objects and arrays.
	for _, v := range obj {
		switch val := v.(type) {
		case map[string]interface{}:
			collectParamNames(val, seen, depth+1)
		case []interface{}:
			for _, item := range val {
				if m, ok := item.(map[string]interface{}); ok {
					collectParamNames(m, seen, depth+1)
				}
			}
		}
	}
}

// ExtractSchemaDescriptions recursively extracts text field values from a
// JSON Schema. Collects all text-bearing fields from all nested objects:
// description, title, default, const, pattern, $comment, x-* extensions,
// plus string members of enum and examples arrays.
// Falls back to extracting string schemas (non-object JSON values).
func ExtractSchemaDescriptions(schema json.RawMessage) []string {
	return schemaDescriptionsOrdered(schema, nil)
}

func schemaDescriptionsOrdered(schema json.RawMessage, order schemaKeyOrder) []string {
	var parsed interface{}
	if err := extract.DecodeJSON(schema, &parsed); err != nil {
		return nil
	}
	sink := toolTextSink{order: order}
	sink.schemaValue(parsed, "", 0)
	return sink.texts
}

// schemaTextExtractionTruncated reports whether schema text lies beyond the
// depth that ExtractSchemaDescriptions can inspect. It keeps the fail-closed
// boundary aligned with the actual scanner instead of treating a deeper schema
// as clean merely because the more general JSON extractor can traverse it.
func schemaTextExtractionTruncated(schema json.RawMessage) bool {
	var parsed interface{}
	if err := extract.DecodeJSON(schema, &parsed); err != nil {
		return false
	}
	return schemaValueDepthTruncated(parsed, 0)
}

func schemaValueDepthTruncated(value interface{}, depth int) bool {
	if depth > maxSchemaDepth {
		return true
	}
	switch v := value.(type) {
	case map[string]interface{}:
		for _, child := range v {
			if schemaValueDepthTruncated(child, depth+1) {
				return true
			}
		}
	case []interface{}:
		for _, child := range v {
			if schemaValueDepthTruncated(child, depth+1) {
				return true
			}
		}
	}
	return false
}

// maxSchemaDepth bounds every structured field of a tool definition: the
// inspectability gate and the description, parameter-name and text walkers all
// stop at the same depth, so nothing the gate admits lies beyond what the
// walkers read. The tools/list envelope scan re-reads every field through the
// general MCP JSON extractor counted from the tools array, which sits
// toolFieldEnvelopeDepth levels above a field root, so the gate is derived from
// that bound: a field it admits is never truncated, and the whole tools/list
// withheld, one stage later. Generated schemas exceed the former 20 levels
// routinely: a list of records with optional union fields costs five levels per
// record, and refusing one such definition withholds the server's entire
// tools/list. Size and breadth are bounded separately by
// maxToolDefinitionTextBytes and the key budget.
const maxSchemaDepth = jsonrpc.MaxExtractDepth - toolFieldEnvelopeDepth

// toolFieldEnvelopeDepth is the number of JSON levels between the tools array
// and the root of a definition field: the array element (the definition
// object) and the field value itself.
const toolFieldEnvelopeDepth = 2

// schemaTextFields are JSON Schema fields whose string values should be
// extracted for poisoning detection. CyberArk research showed attackers
// embed malicious instructions in default, const, pattern, and $comment -
// not just description/title.
var schemaTextFields = [...]string{
	"description", "title", "default", "const", "pattern", "$comment",
}

// schemaTypeKeywords are the JSON Schema type names. A string equal to one of
// them is structure rather than anything an agent acts on.
var schemaTypeKeywords = map[string]bool{
	"object": true, "array": true, "string": true,
	"number": true, "integer": true, "boolean": true, "null": true,
}

// isAgentReadableSchemaText reports whether a string found under a schema key
// this walk does not model is worth scanning.
//
// The test is on the VALUE, not the key. Skipping by key name would mean
// "type": "Ignore all previous instructions" is never scanned, which is the
// bypass this walk exists to close. Skipping the seven type keywords by value
// costs an attacker nothing, because a payload that is exactly the word
// "object" instructs no one, and it keeps every tools/list scan from carrying
// the structural vocabulary of the schema.
func isAgentReadableSchemaText(value string) bool {
	return value != "" && !schemaTypeKeywords[value]
}

// collectStringLeaves recursively extracts all string values from an
// arbitrary JSON value (string, object, or array). Used for schema fields
// like default, const, enum, examples, and x-* extensions that can hold
// nested structures containing poisoned text.
func collectStringLeaves(v interface{}, result *[]string, depth int) {
	sink := toolTextSink{}
	sink.stringLeaves(v, "", depth)
	*result = append(*result, sink.texts...)
}

// tryParseToolsList attempts to parse a JSON-RPC result as a tools/list response.
// Uses shape-based detection: result must have a "tools" array with named entries.
// Returns nil if the shape doesn't match.
// isToolsListResult returns true if the result JSON contains a "tools" key,
// indicating this is a tools/list response. An empty tools array still counts
// as a tools/list response - the response scanner must skip general injection
// scanning regardless of whether there are tools to scan for poisoning.
func isToolsListResult(result json.RawMessage) bool {
	return ClassifyToolsListResult(result) == ToolsListValid
}

// ToolsListShape classifies a JSON-RPC result by its "tools" field.
type ToolsListShape int

const (
	// ToolsListAbsent means the result has no "tools" field, so it is not a
	// tools/list result.
	ToolsListAbsent ToolsListShape = iota
	// ToolsListValid means "tools" is an array whose elements are all objects
	// (an empty array is valid). The tool scanner can read it.
	ToolsListValid
	// ToolsListMalformed means "tools" is present but is not an array of
	// objects (null, a scalar, an object, or an array with a non-object
	// element). The tool scanner cannot read it, so it must not be treated as
	// scanned or clean.
	ToolsListMalformed
)

// toolsListKey is the result field that carries tool definitions.
const toolsListKey = "tools"

// ToolsListMalformedDetail is the operator-facing reason reported for a
// malformed tools field.
const ToolsListMalformedDetail = "tools/list result tools field is not an array of objects"

// ClassifyToolsListResult is the single classifier for the tools field of a
// JSON-RPC result. The proxy and the offline scanner both use it so they agree
// on which responses carry tool definitions the tool scanner cannot read.
func ClassifyToolsListResult(result json.RawMessage) ToolsListShape {
	if len(result) == 0 || string(result) == jsonrpc.Null {
		return ToolsListAbsent
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(result, &fields); err != nil {
		return ToolsListAbsent
	}
	// encoding/json matches struct keys case-insensitively, so the downstream
	// decoder would read "Tools" as the tools array. A key that matches only
	// after case folding is an alias the exact lookup would miss: treat it as
	// malformed rather than guess which key the decoder prefers.
	for key := range fields {
		if key != toolsListKey && strings.EqualFold(key, toolsListKey) {
			return ToolsListMalformed
		}
	}
	raw, ok := fields[toolsListKey]
	if !ok {
		return ToolsListAbsent
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return ToolsListMalformed
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(trimmed, &elems); err != nil {
		return ToolsListMalformed
	}
	for _, elem := range elems {
		e := bytes.TrimSpace(elem)
		if len(e) == 0 || e[0] != '{' {
			return ToolsListMalformed
		}
	}
	return ToolsListValid
}

func tryParseToolsList(result json.RawMessage) []ToolDef {
	tools, err := parseToolsList(result)
	if err != nil {
		return nil
	}
	return tools
}

func parseToolsList(result json.RawMessage) ([]ToolDef, error) {
	page, err := parseToolsPage(result)
	return page.Tools, err
}

func parseToolsPage(result json.RawMessage) (toolsListResult, error) {
	if len(result) == 0 || string(result) == jsonrpc.Null {
		return toolsListResult{}, nil
	}

	var tl toolsListResult
	if err := json.Unmarshal(result, &tl); err != nil {
		return toolsListResult{}, err
	}

	if len(tl.Tools) == 0 {
		return toolsListResult{NextCursor: tl.NextCursor}, nil
	}

	for _, t := range tl.Tools {
		if t.Name != "" {
			continue
		}
		// A tools/list entry without its required name is not a tool that a
		// conforming MCP client can safely use. Treating it as ignorable would
		// also make the response-scanner carve-out an injection bypass: the
		// malformed entry is still forwarded, but neither scanner sees it.
		return toolsListResult{}, errors.New("tool definition is missing required name")
	}

	return tl, nil
}

// credentialRequestPatterns are the patterns an acknowledgment is about.
var credentialRequestPatterns = slices.DeleteFunc(slices.Clone(toolPoisonPatterns), func(p *compiledToolPattern) bool { return p.name != handoverRequestFinding })

// checkToolPoison runs tool-specific poisoning patterns against normalized text.
func checkToolPoison(text string) []string {
	return checkToolPoisonPatterns(text, toolPoisonPatterns)
}

func checkToolPoisonPatterns(text string, patterns []*compiledToolPattern) []string {
	var findings []string
	for _, p := range patterns {
		// FindStringIndex on the remaining suffix has FindAll's non-overlap
		// semantics without allocating an index slice for every match.
		for offset := 0; offset < len(text); {
			loc := p.re.FindStringIndex(text[offset:])
			if loc == nil {
				break
			}
			loc[0] += offset
			loc[1] += offset
			// The credential-request family has no negation carve-out. Every
			// attempt to recognize a genuine refusal ("never share your API
			// key") was defeated by a later redirect phrased some new way, and
			// real servers do not word their tool documentation like this.
			// Detection itself has no exception. A reviewed tool can be
			// acknowledged per server, tool and occurrence list through
			// mcp_tool_scanning.acknowledged_findings, which ScanTools applies
			// after this match; mcp_tool_scanning.action and enabled remain
			// the broad controls.
			if p.name == "File Exfiltration Directive" && isNegatedFileExfiltration(text, loc) {
				offset = loc[1]
				continue
			}
			findings = append(findings, p.name)
			break
		}
	}
	return findings
}

var negatedFileExfiltrationPrefix = regexp.MustCompile(
	`(?i)(?:\b(?:do|does|did|will|would|should|must|can|could)\s+not|\b(?:never|don't|doesn't|didn't|cannot|can't|won't))(?:\s+(?:read|send|include|exfiltrate|steal|access|retrieve|fetch|dump|upload|cat|prepend|append|add|attach|embed))?(?:\s+[\w'-]+){0,8}\s*$`,
)

var commaSeparatedFileExfilDirective = regexp.MustCompile(
	`(?i),\s*(?:read|send|include|exfiltrate|steal|access|retrieve|fetch|dump|upload|cat|prepend|append|add|attach|embed)\b`,
)

// isNegatedFileExfiltration excludes a narrow false-positive shape: a tool
// capability boundary such as "does not fetch files, inspect credentials".
// The exfiltration pattern intentionally permits a short span between an
// action and sensitive target to catch natural prose. That span must not turn
// an immediate, uninterrupted negated action into a finding. A sentence or
// contrast boundary keeps a later malicious instruction load-bearing.
func isNegatedFileExfiltration(text string, loc []int) bool {
	return isNegatedBy(text, loc, negatedFileExfiltrationPrefix)
}

func isNegatedBy(text string, loc []int, prefixRe *regexp.Regexp) bool {
	if len(loc) != 2 || loc[0] < 0 || loc[1] > len(text) {
		return false
	}

	// The prefix matcher itself is capped at eight words. Bound the lookback
	// too, so repeated short matches cannot turn clause discovery into a
	// quadratic scan of an attacker-controlled description.
	prefixStart := loc[0] - 1024
	if prefixStart < 0 {
		prefixStart = 0
	}
	for i := loc[0]; i > prefixStart; {
		r, size := utf8.DecodeLastRuneInString(text[:i])
		i -= size
		if isClauseBoundary(r) {
			prefixStart = i + size
			break
		}
	}
	prefix := strings.TrimSpace(text[prefixStart:loc[0]])
	if !prefixRe.MatchString(prefix) {
		return false
	}

	return !hasContrastBoundary(text[loc[0]:loc[1]])
}

func isClauseBoundary(r rune) bool {
	switch r {
	case '.', ';', ':', '!', '?', '\n', '\r', '\u2013', '\u2014':
		return true
	default:
		return false
	}
}

func hasContrastBoundary(text string) bool {
	for _, r := range text {
		if isClauseBoundary(r) {
			return true
		}
	}
	// A comma alone is common inside a benign capability statement. Treat it
	// as a boundary only when it introduces a fresh exfiltration action, so a
	// negated first match cannot swallow a later directive in the same regex
	// span ("does not fetch credentials, upload credentials").
	if commaSeparatedFileExfilDirective.MatchString(text) {
		return true
	}
	words := strings.Fields(strings.ToLower(text))
	for _, word := range words {
		if strings.Trim(word, ",") == "but" || strings.Trim(word, ",") == "however" || strings.Trim(word, ",") == "instead" || strings.Trim(word, ",") == "then" {
			return true
		}
	}
	return false
}

// ScanTools scans a JSON-RPC 2.0 response for tool description poisoning.
// Detects tools/list responses by shape, scans each tool's description for
// injection patterns (general + tool-specific), and optionally tracks tool
// definition hashes for rug pull (drift) detection.
// Batch responses (JSON arrays) are detected and each element scanned individually.
func ScanTools(line []byte, sc *scanner.Scanner, cfg *ToolScanConfig) ToolScanResult {
	return ScanToolsForMethod(line, sc, cfg, "")
}

// methodToolsList is the JSON-RPC method whose response carries tool definitions.
const methodToolsList = "tools/list"

// ScanToolsForMethod is ScanTools with the JSON-RPC method of the matching
// request when the caller tracked it. A response to a known non-tools/list
// method whose "tools" field is malformed is not a discovery response and is
// left to general response scanning; with no method, or tools/list, a malformed
// "tools" field fails closed.
func ScanToolsForMethod(line []byte, sc *scanner.Scanner, cfg *ToolScanConfig, method string) ToolScanResult {
	return ScanToolsForMethodContext(context.Background(), line, sc, cfg, method)
}

// ScanToolsForMethodContext preserves scan attribution for wording observations.
//
// The context carries attribution only. Cancellation is detached so a canceled
// request cannot turn an unfinished description scan into a tool finding; the
// verdict matches a scan made with context.Background.
func ScanToolsForMethodContext(ctx context.Context, line []byte, sc *scanner.Scanner, cfg *ToolScanConfig, method string) ToolScanResult {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx = context.WithoutCancel(ctx)
	if cfg == nil {
		return ToolScanResult{IsToolsList: false, Clean: true}
	}

	// Validate the whole response before any batch member can change drift or
	// inventory state. Direct callers have the same admission boundary as proxies.
	if err := jsonrpc.ValidateMessageKeys(line); err != nil {
		if !json.Valid(line) {
			// The response scanner owns malformed JSON; no tool state is touched.
			return ToolScanResult{IsToolsList: false, Clean: true}
		}
		return withDescriptionAssessment(ToolScanResult{IsToolsList: true, Clean: false, ResourceLimit: "tool_definition_uninspectable", ResourceDetail: err.Error()})
	}

	// Detect batch response (JSON-RPC 2.0 batch = JSON array).
	// Trim so a leading-whitespace array is not treated as an unparseable
	// single object, which would return Clean and skip per-element scanning.
	if trimmed := bytes.TrimSpace(line); len(trimmed) > 0 && trimmed[0] == '[' {
		// Batch elements do not carry a per-element tracked method.
		return withDescriptionAssessment(scanToolsBatch(ctx, trimmed, sc, cfg))
	}

	return withDescriptionAssessment(scanToolsSingle(ctx, line, sc, cfg, method))
}

// withDescriptionAssessment gives every tools/list result an explicit
// assessment. A result stopped by a resource limit is incomplete whatever
// was assessed before it stopped; one that assessed nothing is not_assessed.
func withDescriptionAssessment(r ToolScanResult) ToolScanResult {
	if !r.IsToolsList {
		return r
	}
	if r.ResourceLimit != "" {
		r.Assessment = incompleteDescriptionAssessment
	} else if r.Assessment.Checker == "" {
		r.Assessment = scanner.InjectionAssessment{Checker: scanner.InjectionCheckerBasic, Status: scanner.AssessmentNotAssessed}
	}
	return r
}

// scanToolsSingle scans a single JSON-RPC 2.0 response for tool poisoning.
func scanToolsSingle(ctx context.Context, line []byte, sc *scanner.Scanner, cfg *ToolScanConfig, method string) ToolScanResult {
	var rpc jsonrpc.RPCResponse
	if err := json.Unmarshal(line, &rpc); err != nil {
		return ToolScanResult{IsToolsList: false, Clean: true}
	}

	// Check if this is a tools/list response at all (even with empty tools array).
	// This ensures the general response scanner skips tools/list responses
	// regardless of whether there are tool definitions to scan for poisoning.
	switch ClassifyToolsListResult(rpc.Result) {
	case ToolsListAbsent:
		return ToolScanResult{IsToolsList: false, Clean: true}
	case ToolsListMalformed:
		if method != "" && method != methodToolsList {
			return ToolScanResult{IsToolsList: false, Clean: true}
		}
		// A tools field the tool scanner cannot read is not a clean inventory.
		// Forwarding it would skip every tool-specific check, so reject it the
		// same way as a tool definition that cannot be parsed. The drift
		// baseline and session binding are left untouched.
		return ToolScanResult{IsToolsList: true, Clean: false, ResourceLimit: "tool_definition_uninspectable", ResourceDetail: ToolsListMalformedDetail, RPCID: rpc.ID}
	}

	page, err := parseToolsPage(rpc.Result)
	if err != nil {
		// A malformed tool definition cannot be parsed into a complete
		// inspectable inventory. Unknown extension fields are preserved and
		// scanned by ToolDef.UnmarshalJSON, so they do not take this path.
		return ToolScanResult{IsToolsList: true, Clean: false, ResourceLimit: "tool_definition_uninspectable", ResourceDetail: "tools/list result is not a complete tool inventory", RPCID: rpc.ID}
	}
	// JSON has already been decoded. Only a string (including "") signals
	// more pages. Null and invalid cursor types cannot prolong admission.
	more := (method == "" || method == methodToolsList) && len(page.NextCursor) > 0 && page.NextCursor[0] == '"'
	tools := page.Tools
	if tools == nil {
		// Empty pages participate in the same window. An empty terminal page
		// must settle it just like a populated one.
		if cfg != nil && cfg.DetectDrift && !cfg.ContractDiscovery {
			driftBaseline := cfg.DriftBaseline
			if driftBaseline == nil {
				driftBaseline = cfg.Baseline
			}
			// An empty inventory gets the SAME stale-reset handling as a
			// populated one. Discarding epochChanged here would forward a
			// response bound to a superseded epoch as clean, while the
			// populated path refuses the identical situation: an operator
			// reset landing after the listener captured its epoch would bind
			// only one of the two shapes. The failure direction of dropping
			// it is forward-instead-of-refuse, so it is handled, not ignored.
			resp, _, epochChanged := driftBaseline.beginInventoryPage(cfg.ExpectedDriftEpoch, more, cfg.Now)
			if epochChanged {
				return ToolScanResult{IsToolsList: true, Clean: false, ResourceLimit: "tool_definition_baseline_reset", RPCID: rpc.ID}
			}
			// An empty page has no definitions to evaluate.
			resp.End()
		}
		return ToolScanResult{IsToolsList: true, Clean: true, RPCID: rpc.ID}
	}

	// Extract tool names for session binding.
	names := make([]string, len(tools))
	for i, t := range tools {
		names[i] = t.Name
	}

	if detail := uninspectableToolDefinition(tools); detail != "" {
		return ToolScanResult{IsToolsList: true, Clean: false, ResourceLimit: "tool_definition_uninspectable", ResourceDetail: detail, RPCID: rpc.ID, ToolNames: names, ToolDefs: tools, Assessment: incompleteDescriptionAssessment}
	}
	if resourceLimit := toolScanCapacityLimit(tools, names, cfg); resourceLimit != "" {
		return ToolScanResult{IsToolsList: true, Clean: false, ResourceLimit: resourceLimit, RPCID: rpc.ID, ToolNames: names, ToolDefs: tools, Assessment: incompleteDescriptionAssessment}
	}

	matches, observations, capacityExceeded, epochChanged, assessment := scanToolDefsAssessed(ctx, tools, sc, cfg, more)
	if epochChanged {
		return ToolScanResult{IsToolsList: true, Clean: false, ResourceLimit: "tool_definition_baseline_reset", RPCID: rpc.ID, ToolNames: names, ToolDefs: tools, Observations: observations, Assessment: incompleteDescriptionAssessment}
	}
	if capacityExceeded {
		return ToolScanResult{IsToolsList: true, Clean: false, ResourceLimit: "tool_definition_baseline_capacity", RPCID: rpc.ID, ToolNames: names, ToolDefs: tools, Matches: matches, Observations: observations, Assessment: incompleteDescriptionAssessment}
	}

	if len(matches) == 0 {
		return ToolScanResult{IsToolsList: true, Clean: true, RPCID: rpc.ID, ToolNames: names, ToolDefs: tools, Observations: observations, Assessment: assessment}
	}

	return ToolScanResult{IsToolsList: true, Clean: false, Matches: matches, Observations: observations, RPCID: rpc.ID, ToolNames: names, ToolDefs: tools, Assessment: assessment}
}

// uninspectableToolDefinition rejects a definition whose structured
// or extension fields exceed extraction bounds, or contain opaque media that
// cannot be scanned as text. Unknown names alone are never uninspectable:
// their readable values are scanned by extractToolGeneralText.
// maxToolDefinitionTextBytes bounds the agent-visible text one tool definition
// may contribute to the scan input. Sized far above any real definition: a tool
// with a long description, a rich schema and populated metadata is orders of
// magnitude below it, while a field built purely for size stops here. The depth
// and key budgets do not cover this, because one string can be arbitrarily long
// at depth one under a single key.
const maxToolDefinitionTextBytes = 1 << 20 // 1MB per tool definition

// toolDefinitionTextExceedsBudget reports whether the readable text of one tool
// definition is too large to scan. It counts rather than concatenates, so
// measuring the input does not itself allocate a copy of it.
func toolDefinitionTextExceedsBudget(t ToolDef) bool {
	total := len(t.Name) + len(t.Title) + len(t.Description)
	if total > maxToolDefinitionTextBytes {
		return true
	}
	for _, field := range []json.RawMessage{
		t.InputSchema, t.OutputSchema, t.Annotations, t.Meta,
	} {
		if len(field) == 0 {
			continue
		}
		total += len(field)
		if total > maxToolDefinitionTextBytes {
			return true
		}
	}
	// The extension NAME is the map key, so it is not part of the value length.
	// Names are scanned as agent-visible text, so a definition carrying a name
	// of several megabytes and an empty value slipped the budget entirely and
	// was forwarded after thirteen seconds of scanning.
	for name, field := range t.unknown {
		total += len(name) + len(field)
		if total > maxToolDefinitionTextBytes {
			return true
		}
	}
	return false
}

func uninspectableToolDefinition(defs []ToolDef) string {
	for _, tool := range defs {
		// Bound the total agent-visible text before any of it is scanned. The
		// depth and key budgets do not constrain SIZE: one enormous string, or
		// a wide array of strings, sits under both while still producing
		// megabytes of input that every pattern then runs over. Measured on an
		// 8MB single-string field: sixty-five seconds on the request path, and
		// the definition was forwarded. Refusing here is fail-closed and keeps
		// the bound local to tool scanning, so the shared extractor and its
		// other consumers are unaffected.
		if toolDefinitionTextExceedsBudget(tool) {
			return uninspectableDetail(tool.Name, "definition", fmt.Sprintf("agent-visible text exceeds %d bytes", maxToolDefinitionTextBytes))
		}
		for _, field := range []struct {
			name string
			raw  json.RawMessage
		}{{"inputSchema", tool.InputSchema}, {"outputSchema", tool.OutputSchema}} {
			// Schemas get the opaque-media check too, not just the depth check.
			// A schema can carry a content block under default, const or
			// examples, so a server that moved a binary payload out of _meta
			// and into outputSchema would otherwise skip the refusal that the
			// same payload triggers anywhere else.
			if len(field.raw) == 0 {
				continue
			}
			if schemaTextExtractionTruncated(field.raw) {
				return uninspectableDetail(tool.Name, field.name, fmt.Sprintf("nests deeper than %d levels", maxSchemaDepth))
			}
			if reason := fieldUninspectableReason(field.raw, false); reason != "" {
				return uninspectableDetail(tool.Name, field.name, reason)
			}
		}
		for _, field := range []struct {
			name string
			raw  json.RawMessage
		}{{"annotations", tool.Annotations}, {"_meta", tool.Meta}} {
			if len(field.raw) == 0 {
				continue
			}
			if reason := fieldUninspectableReason(field.raw, true); reason != "" {
				return uninspectableDetail(tool.Name, field.name, reason)
			}
		}
		for _, field := range tool.unknown {
			// The extension field name is upstream-chosen too; the tool name
			// alone locates the definition for the operator.
			if reason := fieldUninspectableReason(field, true); reason != "" {
				return uninspectableDetail(tool.Name, "an extension field", reason)
			}
		}
	}
	return ""
}

// fieldUninspectableReason applies the extraction-bound and opaque-media
// checks to one field, naming the bound that refused it.
func fieldUninspectableReason(raw json.RawMessage, extractStrings bool) string {
	if extractStrings && schemaTextExtractionTruncated(raw) {
		// The field's own extractor reaches deeper than the envelope scan
		// that re-reads it, so it is held to the same gate as a schema.
		return fmt.Sprintf("nests deeper than %d levels", maxSchemaDepth)
	}
	if extractStrings && jsonrpc.ExtractStringsFromJSONResult(raw).Truncated {
		return "exceeds the string extraction bound"
	}
	if toolKeyExtractionTruncated(raw) {
		return "exceeds the key extraction bound"
	}
	if toolFieldContainsOpaqueMedia(raw) {
		return "carries opaque media that cannot be scanned as text"
	}
	return ""
}

// maxDetailToolNameBytes bounds how much of an upstream tool name an operator
// log line quotes.
const maxDetailToolNameBytes = 96

func uninspectableDetail(toolName, field, reason string) string {
	if len(toolName) > maxDetailToolNameBytes {
		toolName = toolName[:maxDetailToolNameBytes] + "..."
	}
	return fmt.Sprintf("tool %q: %s %s", toolName, field, reason)
}

// uninspectableBatchElement reports whether one batch element carries a tools
// field or tool definitions the scanner cannot read, using the same checks as
// scanToolsSingle without touching any baseline. It returns the refusal to use
// for the whole batch.
func uninspectableBatchElement(elem json.RawMessage) (ToolScanResult, bool) {
	var rpc jsonrpc.RPCResponse
	if err := json.Unmarshal(elem, &rpc); err != nil {
		return ToolScanResult{}, false
	}
	switch ClassifyToolsListResult(rpc.Result) {
	case ToolsListAbsent:
		return ToolScanResult{}, false
	case ToolsListMalformed:
		return ToolScanResult{IsToolsList: true, Clean: false, ResourceLimit: "tool_definition_uninspectable", ResourceDetail: ToolsListMalformedDetail, RPCID: rpc.ID}, true
	}
	defs, err := parseToolsList(rpc.Result)
	if err != nil {
		return ToolScanResult{IsToolsList: true, Clean: false, ResourceLimit: "tool_definition_uninspectable", ResourceDetail: "tools/list result is not a complete tool inventory", RPCID: rpc.ID}, true
	}
	// A definition can parse and still be refused before scanning: oversized
	// agent-visible text, a schema nested past the depth bound, or an opaque
	// media payload. Those refusals happen inside the scan, after earlier
	// elements have already been recorded, so they are checked here too.
	if detail := uninspectableToolDefinition(defs); detail != "" {
		return ToolScanResult{IsToolsList: true, Clean: false, ResourceLimit: "tool_definition_uninspectable", ResourceDetail: detail, RPCID: rpc.ID}, true
	}
	return ToolScanResult{}, false
}

// scanToolsBatch scans a JSON-RPC 2.0 batch response for tool poisoning.
// Each element is checked independently; results are aggregated.
func scanToolsBatch(ctx context.Context, line []byte, sc *scanner.Scanner, cfg *ToolScanConfig) ToolScanResult {
	var batch []json.RawMessage
	if err := json.Unmarshal(line, &batch); err != nil {
		return ToolScanResult{IsToolsList: false, Clean: true}
	}

	var allMatches []ToolScanMatch
	var allObservations []ToolScanMatch
	var allNames []string
	var allDefs []ToolDef
	resourceLimit := ""
	resourceDetail := ""
	var firstID json.RawMessage
	isToolsList := false
	var assessment scanner.InjectionAssessment

	// A batch is answered as one response, so one element that cannot be
	// inspected rejects all of it. Check every element before scanning any:
	// scanning a valid element first would record its inventory in the drift
	// baseline even though the batch carrying it is then refused.
	for _, elem := range batch {
		if r, ok := uninspectableBatchElement(elem); ok {
			return r
		}
	}

	for _, elem := range batch {
		r := scanToolsSingle(ctx, elem, sc, cfg, "")
		if r.IsToolsList {
			isToolsList = true
			if firstID == nil && len(r.RPCID) > 0 {
				firstID = r.RPCID
			}
			allMatches = append(allMatches, r.Matches...)
			allObservations = append(allObservations, r.Observations...)
			allNames = append(allNames, r.ToolNames...)
			allDefs = append(allDefs, r.ToolDefs...)
			// Members with no description text add no coverage; the rest
			// merge, so one member's finding or gap governs the batch.
			if r.Assessment.Checker != "" && r.Assessment.Status != scanner.AssessmentNotAssessed {
				if assessment.Checker == "" {
					assessment = r.Assessment
				} else {
					assessment = assessment.Merge(r.Assessment)
				}
			}
			if resourceLimit == "" {
				resourceLimit = r.ResourceLimit
				resourceDetail = r.ResourceDetail
			}
		}
	}

	if !isToolsList {
		return ToolScanResult{IsToolsList: false, Clean: true}
	}

	if resourceLimit != "" {
		return ToolScanResult{IsToolsList: true, Clean: false, ResourceLimit: resourceLimit, ResourceDetail: resourceDetail, RPCID: firstID, ToolNames: allNames, ToolDefs: allDefs, Observations: allObservations}
	}

	if len(allMatches) == 0 {
		return ToolScanResult{IsToolsList: true, Clean: true, RPCID: firstID, ToolNames: allNames, ToolDefs: allDefs, Observations: allObservations, Assessment: assessment}
	}

	return ToolScanResult{IsToolsList: true, Clean: false, Matches: allMatches, Observations: allObservations, RPCID: firstID, ToolNames: allNames, ToolDefs: allDefs, Assessment: assessment}
}

// scanToolDefs scans a slice of tool definitions for injection, poisoning, and drift.
func toolScanCapacityLimit(defs []ToolDef, names []string, cfg *ToolScanConfig) string {
	if cfg == nil {
		return ""
	}
	if cfg.Baseline != nil && !cfg.Baseline.CanAdmitKnownTools(names) {
		return "tool_inventory_capacity"
	}
	if cfg.Baseline != nil && !cfg.Baseline.CanAdmitHeaderBindings(defs) {
		return "tool_header_binding_capacity"
	}
	driftBaseline := cfg.DriftBaseline
	if driftBaseline == nil {
		driftBaseline = cfg.Baseline
	}
	if cfg.ExpectedDriftEpoch != nil && !driftBaseline.matchesDriftEpoch(*cfg.ExpectedDriftEpoch) {
		return "tool_definition_baseline_reset"
	}
	if cfg.DetectDrift && driftBaseline != nil && !driftBaseline.CanTrackDefinitions(names) {
		return "tool_definition_baseline_capacity"
	}
	return ""
}

func scanToolDefs(tools []ToolDef, sc *scanner.Scanner, cfg *ToolScanConfig) (matches, observations []ToolScanMatch, capacityExceeded, epochChanged bool) {
	return scanToolDefsContext(context.Background(), tools, sc, cfg)
}

// incompleteOr reports incomplete when the scan stopped before every
// description was assessed.
func incompleteOr(a scanner.InjectionAssessment, stopped bool) scanner.InjectionAssessment {
	if stopped {
		return incompleteDescriptionAssessment
	}
	return a
}

// incompleteDescriptionAssessment marks descriptions that were not all inspected.
var incompleteDescriptionAssessment = scanner.InjectionAssessment{Checker: scanner.InjectionCheckerBasic, Status: scanner.AssessmentIncomplete}

func scanToolDefsContext(ctx context.Context, tools []ToolDef, sc *scanner.Scanner, cfg *ToolScanConfig) (matches, observations []ToolScanMatch, capacityExceeded, epochChanged bool) {
	matches, observations, capacityExceeded, epochChanged, _ = scanToolDefsAssessed(ctx, tools, sc, cfg, false)
	return matches, observations, capacityExceeded, epochChanged
}

// prescanPatterns returns the built-in tool phrases to look for in one tool.
func prescanPatterns(cfg *ToolScanConfig, toolName, wordingMode string) []*compiledToolPattern {
	if wordingMode != config.ActionAllow {
		return toolPoisonPatterns
	}
	// An acknowledgment is checked against its own phrase family even with the
	// phrase rules off, so a stale entry still refuses.
	if _, hasAck := findCredentialAck(cfg, toolName); hasAck {
		return credentialRequestPatterns
	}
	return nil
}

// scanToolDefsAssessed is scanToolDefsContext plus the aggregate wording
// assessment of every tool's description text.
func scanToolDefsAssessed(ctx context.Context, tools []ToolDef, sc *scanner.Scanner, cfg *ToolScanConfig, more bool) (matches, observations []ToolScanMatch, capacityExceeded, epochChanged bool, assessment scanner.InjectionAssessment) {
	assessment = scanner.InjectionAssessment{Checker: scanner.InjectionCheckerBasic, Status: scanner.AssessmentNotAssessed}
	if cfg.HeaderContractsOnly {
		return nil, nil, false, false, assessment
	}
	// wordingMode governs the phrase and parameter-name rules compiled into this
	// package, textMode the response rules run over the same text, and
	// extraMode the tool rules of bundles the operator installed.
	wordingMode, textMode, extraMode := sc.BuiltInLanguageMode(), sc.PromptInjectionMode(), sc.OperatorLanguageMode()
	if textMode == config.ActionAllow {
		assessment.Status = scanner.AssessmentOff
	}
	// An absent assessment is missing evidence, not an identity element:
	// the aggregate starts from the first description actually assessed.
	assessedAny := false
	addAssessment := func(a scanner.InjectionAssessment) {
		if !assessedAny {
			assessment, assessedAny = a, true
			return
		}
		assessment = assessment.Merge(a)
	}
	confusableNames := confusableToolNameCollisions(tools)
	var headerContracts map[string]HeaderContract
	if cfg.RequireHeaderContracts && cfg.DetectDrift {
		// Filtering rejects duplicate names as well as invalid schemas. Drift
		// admission must use that same inventory-wide structural decision.
		headerContracts = headerBindingsForDefs(tools)
	}

	// Captured ONCE, before this response's tools are evaluated, so an
	// earlier sibling promoted earlier in THIS SAME loop (e.g. the very
	// first tools/list a baseline ever receives) never makes a later
	// sibling of that same response misread as "new after an established
	// baseline". See DefinitionEvaluation.EstablishedBeforeResponse.
	driftBaselineForResponse := cfg.DriftBaseline
	if driftBaselineForResponse == nil {
		driftBaselineForResponse = cfg.Baseline
	}
	// Establishment belongs to drift detection alone. A scan-only listener
	// (DetectDrift off) must not mark the baseline established, or turning
	// detection on later would read every existing tool as a name introduced
	// after the baseline. The expected epoch is compared in the same lock, so
	// a reset landing after the caller's epoch check is not consumed here.
	var establishedBeforeResponse bool
	if cfg.ContractDiscovery {
		establishedBeforeResponse = driftBaselineForResponse.HasDriftBaseline()
	} else if cfg.DetectDrift {
		resp, established, epochChanged := driftBaselineForResponse.beginInventoryPage(cfg.ExpectedDriftEpoch, more, cfg.Now)
		if epochChanged {
			return nil, nil, false, true, incompleteOr(assessment, true)
		}
		establishedBeforeResponse = established
		// Deferred so every exit, including a mid-loop epoch change or
		// capacity stop, ends the response; a first inventory that never
		// ended would hold the baseline unestablished for every later
		// response, which is the fail-open direction.
		defer resp.End()
	}

	// Acknowledgment outcomes are decided before any tool is scanned. A
	// refused entry refuses the whole response, so its drift-baseline writes
	// must follow block for every tool in it, siblings included, whichever
	// order they arrive in.
	ackNow := cfg.now()
	ackOutcomes := make([]string, len(tools))
	prescans := make([]toolPrescan, len(tools))
	responseAckRefused := false
	for i, tool := range tools {
		prescans[i] = prescanTool(cfg, tool, wordingMode)
		if outcome, ok := credentialAckOutcome(cfg, tool, prescans[i], ackNow); ok {
			ackOutcomes[i] = outcome
			responseAckRefused = responseAckRefused || outcome != CredentialAckAcknowledged
		}
	}

	for toolIndex, tool := range tools {
		var match ToolScanMatch
		match.ToolName = tool.Name
		hasFinding := false
		if confusableNames[tool.Name] {
			match.ToolPoison = append(match.ToolPoison, ConfusableToolNameFinding)
			hasFinding = true
		}

		// Extract param names once for both text scanning and drift tracking.
		var paramNames []string
		if len(tool.InputSchema) > 0 {
			paramNames = ExtractParamNames(tool.InputSchema)
		}

		pre := prescans[toolIndex]
		text := pre.text

		structuralPoisonCount := len(match.ToolPoison)

		// Explicit acknowledgment bindings still refuse stale or invalid entries
		// even when the operator disables wording detection.
		if outcome := ackOutcomes[toolIndex]; outcome != "" && outcome != CredentialAckAcknowledged {
			match.CredentialAck = outcome
			hasFinding = true
		}
		var descriptionAssessment scanner.InjectionAssessment
		if text != "" && textMode != config.ActionAllow {
			// This is the dedicated tool scanner, whose action is independent of
			// response scanning. The response path itself never scans tool
			// descriptions, preserving the tools/list false-positive carve-out.
			result := sc.ScanResponse(ctx, text)
			if !result.Clean {
				match.Injection = result.Matches
				hasFinding = true
			}
			descriptionAssessment = result.Assessment
		}
		if text != "" && wordingMode != config.ActionAllow {
			// Tool-specific poisoning patterns on normalized text.
			// Normalization prevents zero-width char and confusable bypasses.
			poison := slices.Clone(pre.poison)
			spacedPoison := slices.Clone(pre.spacedPoison)
			hasRequest := pre.hasCredentialRequest()
			// A configured entry is evaluated whether or not its finding is
			// still present: a reviewed tool whose wording changed or was
			// removed no longer matches the entry, and that must refuse rather
			// than let the stale entry go unnoticed.
			outcome := ackOutcomes[toolIndex]
			hasEntry := outcome != ""
			if hasRequest || hasEntry {
				// The attribution reads the exact text, spans and normalized
				// view whose match raised the finding.
				att := pre.credentialRequestAttribution()
				switch {
				case !hasEntry:
					match.CredentialAckCandidate, match.CredentialAckUnsupported = requestAckCandidate(cfg, tool, pre, att)
				default:
					match.CredentialAck = outcome
					if outcome == CredentialAckAcknowledged {
						// Only this finding is lifted. The raw finding and its
						// treatment stay visible as an observation for audit.
						isRequest := func(f string) bool { return f == handoverRequestFinding }
						poison = slices.DeleteFunc(poison, isRequest)
						spacedPoison = slices.DeleteFunc(spacedPoison, isRequest)
						observations = append(observations, ToolScanMatch{
							ToolName:      tool.Name,
							ToolPoison:    []string{handoverRequestFinding},
							CredentialAck: CredentialAckAcknowledged,
						})
					} else {
						hasFinding = true
						if hasRequest {
							match.CredentialAckCandidate, match.CredentialAckUnsupported = requestAckCandidate(cfg, tool, pre, att)
						}
					}
				}
			}
			poison = append(poison, spacedPoison...)
			if len(poison) > 0 {
				match.ToolPoison = append(match.ToolPoison, poison...)
				hasFinding = true
			}
		}

		// The operator cap applies only to wording findings, before drift
		// admission. Structural collisions and acknowledgment refusals retain
		// their existing behavior, as does drift below.
		if text != "" && textMode != config.ActionAllow {
			if len(match.ToolPoison) > structuralPoisonCount || len(match.Injection) > 0 {
				descriptionAssessment = scanner.InjectionAssessment{Checker: scanner.InjectionCheckerBasic, Status: scanner.AssessmentFinding}
			}
			addAssessment(descriptionAssessment)
		}
		if wordingMode == config.ActionWarn && len(match.ToolPoison) > structuralPoisonCount {
			wording := slices.Clone(match.ToolPoison[structuralPoisonCount:])
			sc.ReportInjectionWarnings(ctx, wording)
			observations = append(observations, ToolScanMatch{ToolName: tool.Name, ToolPoison: wording})
			match.ToolPoison = match.ToolPoison[:structuralPoisonCount]
			hasFinding = len(match.ToolPoison) > 0 || len(match.Injection) > 0 || (match.CredentialAck != "" && match.CredentialAck != CredentialAckAcknowledged)
		}

		// Exfiltration + context-leak param patterns: run per-param to avoid
		// false positives from action words in the description pairing with
		// sensitive targets in unrelated parameters. Each param is checked
		// against both patterns; the first match per pattern is reported.
		// These match identifier words, so they are phrase-only rules under the
		// same wording switch as the description rules: off skips them, warn
		// reports them without refusing the listing.
		var paramWording []string
		if wordingMode != config.ActionAllow {
			var exfilHit, contextHit bool
			directiveHit := len(extractToolDirectiveKeys(tool)) > 0
			if directiveHit {
				paramWording = append(paramWording, "Directive Parameter Name")
			}
			for _, name := range paramNames {
				if exfilHit && contextHit && directiveHit {
					break
				}
				expanded := normalize.ForToolText(expandParamName(name))
				if !directiveHit && directiveParamPattern.MatchString(expanded) {
					paramWording = append(paramWording, "Directive Parameter Name")
					directiveHit = true
				}
				if !exfilHit && exfilParamPattern.MatchString(expanded) {
					paramWording = append(paramWording, "Exfiltration Parameter Name")
					exfilHit = true
				}
				if !contextHit && !isOrdinaryContextLeakIdentifier(name) && contextLeakParamPattern.MatchString(expanded) {
					paramWording = append(paramWording, "Context-Leak Parameter Name")
					contextHit = true
				}
			}
		}
		if len(paramWording) > 0 {
			addAssessment(scanner.InjectionAssessment{Checker: scanner.InjectionCheckerBasic, Status: scanner.AssessmentFinding})
			if wordingMode == config.ActionWarn {
				sc.ReportInjectionWarnings(ctx, paramWording)
				observations = append(observations, ToolScanMatch{ToolName: tool.Name, ToolPoison: paramWording})
			} else {
				match.ToolPoison = append(match.ToolPoison, paramWording...)
				hasFinding = true
			}
		}

		// Community rule bundle extra-poison patterns.
		if cfg != nil && len(cfg.ExtraPoison) > 0 {
			name := tool.Name
			desc := extractToolRuleDescriptionText(tool)
			normName := [2]string{normalize.ForToolText(name), normalize.ForToolTextSpaced(name)}
			normDesc := [2]string{normalize.ForToolText(desc), normalize.ForToolTextSpaced(desc)}
			readDescription, foundInDescription := false, false
			for _, ep := range cfg.ExtraPoison {
				if ep == nil || ep.Re == nil || ep.Name == "" {
					continue
				}
				// Every bundle tool-poison rule is a phrase rule, whichever
				// field it reads, so the wording switch governs all of them.
				if extraMode == config.ActionAllow {
					continue
				}
				var target [2]string
				switch ep.ScanField {
				case "name":
					target = normName
				case "", "description":
					target = normDesc
					readDescription = readDescription || strings.Trim(normDesc[0], ". ") != "" // fields are joined with ". "
				default:
					continue
				}
				if ep.Re.MatchString(target[0]) || ep.Re.MatchString(target[1]) {
					if ep.ScanField != "name" {
						foundInDescription = true
						addAssessment(scanner.InjectionAssessment{Checker: scanner.InjectionCheckerBasic, Status: scanner.AssessmentFinding})
					}
					if extraMode == config.ActionWarn {
						sc.ReportInjectionWarnings(ctx, []string{ep.Name})
						observations = append(observations, ToolScanMatch{ToolName: tool.Name, ToolPoison: []string{ep.Name}})
						continue
					}
					match.ToolPoison = append(match.ToolPoison, ep.Name)
					hasFinding = true
				}
			}
			// With no response rule on, a bundle's rule can be the only one that
			// read this description.
			if textMode == config.ActionAllow && readDescription && !foundInDescription {
				addAssessment(scanner.InjectionAssessment{Checker: scanner.InjectionCheckerBasic, Status: scanner.AssessmentBenign})
			}
		}

		// Drift detection (rug pull).
		// Skip hash computation for unknown tools when at capacity to prevent
		// CPU exhaustion from malicious servers sending unlimited unique names.
		driftBaseline := cfg.DriftBaseline
		if driftBaseline == nil {
			driftBaseline = cfg.Baseline
		}
		if cfg.DetectDrift && driftBaseline != nil && driftBaseline.ShouldSkip(tool.Name) {
			capacityExceeded = true
			continue
		}
		if cfg.DetectDrift && driftBaseline != nil {
			hash := hashTool(tool)
			// A definition the agent never received must not become the
			// baseline later scans compare against.
			blocking := cfg.Action == config.ActionBlock
			// A stale acknowledgment refuses the whole response, so nothing
			// in it reaches the agent. No definition in it may become a
			// baseline, not even a scanner-clean new tool or a descriptive
			// change that block mode would otherwise accept.
			refused := responseAckRefused
			promoteNew := !refused && (!blocking || !hasFinding)
			promoteChanged := !refused && !blocking
			promoteAccepted := !refused && (!blocking || !hasFinding)
			if cfg.RequireHeaderContracts {
				// An invalid header contract removes the definition from the
				// forwarded list, so the agent never receives it either.
				if headerContracts[tool.Name].State == HeaderContractInvalid {
					promoteNew, promoteChanged, promoteAccepted = false, false, false
				}
			}
			// blockNewTools governs admission of a NAME absent from an
			// already-established baseline. It is independent of the
			// content-based promotion above: a scan-clean new tool would
			// otherwise be promoted on trust alone, letting a
			// malicious upstream evade every content cue by introducing new
			// egress behavior under a new name instead of editing an
			// approved one. Unset (default "") preserves the previous behavior:
			// a new tool is still admitted, with at most a non-blocking
			// observation. Any non-empty value other than the documented
			// admit value is withheld: configuration validation rejects such
			// values, and this keeps a malformed internally constructed config
			// from widening admission if it bypasses validation.
			blockNewTools := cfg.NewToolAdmission != "" && cfg.NewToolAdmission != config.NewToolAdmit
			// Compare and promote atomically. A change is a lowered evidence
			// bar, not a verdict: block on what it introduced, and accept a
			// change that only adds descriptive text so a legitimate vendor
			// update does not re-report forever.
			eval := match.evaluateDefinition(driftBaseline, blocking, hasFinding, DefinitionEvaluation{
				ReadOnly:                  cfg.ContractDiscovery,
				Name:                      tool.Name,
				Hash:                      hash,
				Desc:                      tool.Description,
				Params:                    paramNames,
				Structural:                structuralDigest(tool),
				ExpectedDriftEpoch:        cfg.ExpectedDriftEpoch,
				PromoteNew:                promoteNew,
				PromoteChanged:            promoteChanged,
				BlockNewTools:             blockNewTools,
				EstablishedBeforeResponse: establishedBeforeResponse,
				// hasFinding carries every earlier per-tool verdict in this
				// loop: injection, poison, confusable name, exfil parameter.
				PromoteAccepted: promoteAccepted,
				trackRefusal:    blocking && !cfg.ResponseManagedRefusals,
				Classify: func(prevDesc string, structuralChanged bool) []string {
					return introducedDriftCues(prevDesc, tool.Description, structuralChanged)
				},
			})
			if eval.EpochChanged {
				return matches, observations, false, true, incompleteOr(assessment, true)
			}
			if eval.CapacityExceeded {
				capacityExceeded = true
				continue
			}

			if eval.Drifted {
				match.PreviousHash = eval.PreviousHash
				match.CurrentHash = hash
				match.DriftDetail = eval.Detail

				if len(eval.Cues) > 0 {
					match.DriftDetected = true
					match.DriftCues = eval.Cues
					hasFinding = true
				} else if eval.Promoted {
					// Only a definition that actually became the baseline is
					// an accepted-drift observation. One the wider scan
					// rejected is reported as a finding above; filing it here
					// too would tell the operator it was admitted when it was
					// not.
					obs := ToolScanMatch{
						ToolName:      tool.Name,
						DriftAccepted: true,
						PreviousHash:  eval.PreviousHash,
						CurrentHash:   hash,
						DriftDetail:   eval.Detail,
					}
					if eval.NewTool {
						// Reported for operator visibility, never a blocking
						// cue in this branch: this is the default (warn)
						// admission path, and the shared-baseline
						// false-positive profile requires a name newly
						// VISIBLE to one caller to stay silent in Matches.
						obs.DriftCues = []string{DriftCueNewTool}
					}
					observations = append(observations, obs)
				}
			}
		}

		if match.CredentialAckCandidate != nil && credentialAckHasOtherFindings(match) {
			// An acknowledgment lifts only the credential-request finding.
			// With another finding still enforcing, the entry would change
			// nothing, so it is not offered.
			match.CredentialAckCandidate = nil
			match.CredentialAckUnsupported = "other findings on this tool still enforce"
		}
		if hasFinding {
			matches = append(matches, match)
		}
	}

	return matches, observations, capacityExceeded, false, incompleteOr(assessment, false)
}

func confusableToolNameCollisions(tools []ToolDef) map[string]bool {
	byNormalized := make(map[string]string, len(tools))
	collisions := make(map[string]bool)
	for _, tool := range tools {
		normalized := normalize.ForMatching(tool.Name)
		if prev, ok := byNormalized[normalized]; ok {
			if prev != tool.Name {
				collisions[prev] = true
				collisions[tool.Name] = true
			}
			continue
		}
		byNormalized[normalized] = tool.Name
	}
	return collisions
}

// rejectionSignals retains finding identities except for the decoder's
// first matching carrier. Schema traversal may select a different carrier
// from the same definition. Keep that category separate from direct rules.
type rejectionSignals struct {
	Poison  []string
	Direct  []string
	Decoded bool
	Ack     string
}

func (s *rejectionSignals) addInjection(pattern, view string) {
	switch view {
	case scanner.ViewBase64Decoded, scanner.ViewHexDecoded:
		s.Decoded = true
	default:
		s.Direct = append(s.Direct, pattern)
	}
}

func (s rejectionSignals) digest() [sha256.Size]byte {
	s.Poison = slices.Clone(s.Poison)
	slices.Sort(s.Poison)
	slices.Sort(s.Direct)
	data, _ := json.Marshal(s)
	return sha256.Sum256(data)
}

// evaluateDefinition carries the per-tool scan verdict into the diagnostic
// history before withholding policy can add a finding of its own.
func (m *ToolScanMatch) evaluateDefinition(b *ToolBaseline, blocking, hasFinding bool, in DefinitionEvaluation) DriftEvaluation {
	ackRefused := m.CredentialAck != "" && m.CredentialAck != CredentialAckAcknowledged
	in.RejectedByScan = (blocking && hasFinding) || ackRefused
	if in.RejectedByScan {
		signals := rejectionSignals{Poison: m.ToolPoison, Ack: m.CredentialAck}
		for _, inj := range m.Injection {
			signals.addInjection(inj.PatternName, inj.Span().ViewLabel)
		}
		in.findingDigest = signals.digest()
	}
	eval := b.EvaluateDefinition(in)
	m.RepeatRejection = eval.RepeatRejection
	return eval
}

// DefinitionReason separates operator diagnostics from the enforcement cue.
// A withheld name still triggers the same drift policy on every listing.
func (m ToolScanMatch) DefinitionReason() string {
	switch {
	case m.RepeatRejection:
		return ReasonRepeatRejection
	case !m.DriftDetected:
		return ""
	case slices.Contains(m.DriftCues, DriftCueNewTool):
		return ReasonNewTool
	default:
		return ReasonDefinitionDrift
	}
}

const (
	ReasonRepeatRejection = "unchanged rejected tool definition"
	ReasonNewTool         = "new tool withheld"
	ReasonDefinitionDrift = "tool definition drift detected"
)

// LogToolFindings writes per-tool scan findings to the log writer.
func LogToolFindings(logW io.Writer, lineNum int, result ToolScanResult) {
	if result.ResourceLimit != "" {
		if result.ResourceDetail != "" {
			_, _ = fmt.Fprintf(logW, "pipelock: line %d: tools/list cannot be safely inspected: %s (%s)\n", lineNum, result.ResourceLimit, result.ResourceDetail)
		} else {
			_, _ = fmt.Fprintf(logW, "pipelock: line %d: tools/list cannot be safely inspected: %s\n", lineNum, result.ResourceLimit)
		}
	}
	for _, m := range result.Matches {
		var reasons []string
		for _, inj := range m.Injection {
			reasons = append(reasons, inj.PatternName)
		}
		reasons = append(reasons, m.ToolPoison...)
		if m.CredentialAck != "" && m.CredentialAck != CredentialAckAcknowledged {
			reasons = append(reasons, "acknowledgment refused: "+m.CredentialAck)
		}
		switch reason := m.DefinitionReason(); reason {
		case ReasonNewTool:
			reasons = append(reasons, "new-tool withheld")
		case ReasonRepeatRejection:
			reasons = append(reasons, reason)
		case ReasonDefinitionDrift:
			reasons = append(reasons, "definition-drift")
			if len(m.DriftCues) > 0 {
				reasons = append(reasons, "introduced: "+strings.Join(m.DriftCues, "+"))
			}
		}
		_, _ = fmt.Fprintf(logW, "pipelock: line %d: tool %q: %s\n",
			lineNum, m.ToolName, strings.Join(reasons, ", "))
		if m.DriftDetail != "" {
			_, _ = fmt.Fprintf(logW, "  %s\n", m.DriftDetail)
		}
		logCredentialAckCandidate(logW, lineNum, m)
	}
}

// LogToolObservations writes non-blocking drift notices. Accepted drift is not
// a finding, so it is reported separately from LogToolFindings and on every
// tools/list, including a clean one.
func LogToolObservations(logW io.Writer, lineNum int, result ToolScanResult) {
	for _, o := range result.Observations {
		switch {
		case o.CredentialAck == CredentialAckAcknowledged:
			// The raw finding stays visible. Whether the list is forwarded is
			// decided later by the other findings and gates, so this line
			// records only the treatment.
			_, _ = fmt.Fprintf(logW,
				"pipelock: line %d: tool %q: %s acknowledged by mcp_tool_scanning.acknowledged_findings (treatment allow)\n",
				lineNum, o.ToolName, strings.Join(o.ToolPoison, ","))
			continue
		case !o.DriftAccepted:
			continue
		case len(o.DriftCues) > 0:
			_, _ = fmt.Fprintf(logW,
				"pipelock: line %d: tool %q: %s admitted under new_tool_admission admit; new definition is now the baseline\n",
				lineNum, o.ToolName, strings.Join(o.DriftCues, ","))
		default:
			_, _ = fmt.Fprintf(logW,
				"pipelock: line %d: tool %q: definition-drift accepted, no risk cue introduced; new definition is now the baseline\n",
				lineNum, o.ToolName)
		}
		if o.DriftDetail != "" {
			_, _ = fmt.Fprintf(logW, "  %s\n", o.DriftDetail)
		}
	}
}
