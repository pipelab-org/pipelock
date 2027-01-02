// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package config handles loading, validating, and defaulting Pipelock configuration.
package config

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/emitformat"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/redact"
)

// Mode constants for Pipelock operating modes.
const (
	ModeStrict     = "strict"
	ModeBalanced   = "balanced"
	ModeAudit      = "audit"
	ModePermissive = "permissive"
)

// Hook variables set by enterprise builds. Nil in OSS mode.
// These live in config (not edition) to avoid import cycles.
var (
	// ValidateAgentsFunc validates agent profiles in config.
	ValidateAgentsFunc func(cfg *Config) error

	// EnforceLicenseGateFunc verifies license and disables agents if invalid.
	EnforceLicenseGateFunc func(c *Config)

	// MergeAgentProfileFunc merges agent profile overrides into base config.
	MergeAgentProfileFunc func(base *Config, profile *AgentProfile) (*Config, error)
)

// New-tool admission constants for mcp_tool_scanning.new_tool_admission.
// Distinct from the Action* verdict constants below: admission governs
// whether a newly-visible tool NAME is trusted into the drift baseline,
// not what happens to a scanned response.
const (
	NewToolAdmit    = "admit"
	NewToolWithhold = "withhold"
)

// Action constants for scanner and policy responses.
const (
	ActionBlock    = "block"
	ActionRedirect = "redirect"
	ActionWarn     = "warn"
	ActionAsk      = "ask"
	ActionStrip    = "strip"
	ActionForward  = "forward"
	ActionAllow    = "allow"
	ActionDefer    = "defer"
	// ActionStepUp is the resolver terminal token for approval flows that
	// escalate a held action back to human approval.
	ActionStepUp = "step_up"
	// ActionRedact replaces the matched value with a typed placeholder
	// (e.g. "<pl:ipv4:1>"). Irreversible: pipelock holds no mapping.
	// See the redaction-v1 design spec in ops for the semantic model.
	ActionRedact = "redact"
)

// MCP response trust classes control MCP response-scan enforcement. Omitted or
// unmatched servers are treated as untrusted by the MCP proxy and therefore
// fail closed on response-injection findings.
const (
	ResponseTrustUntrusted = "untrusted"
	ResponseTrustReasoning = "reasoning"
)

// Severity constants for chain detection and emit thresholds.
const (
	SeverityInfo     = "info"
	SeverityWarn     = "warn"
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
)

// Event export format constants.
const (
	EmitFormatJSON = emitformat.JSON
	EmitFormatCEF  = emitformat.CEF
	EmitFormatOCSF = emitformat.OCSF
)

// DLP validator names for post-match checksum verification.
const (
	ValidatorLuhn  = "luhn"
	ValidatorMod97 = "mod97"
	ValidatorABA   = "aba"
	ValidatorWIF   = "wif"
	ValidatorXprv  = "xprv"
	ValidatorDEA   = "dea"
	ValidatorNPI   = "npi"
)

// Confidence constants for community rule minimum confidence filtering.
const (
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"
)

// Origin policy constants for WebSocket proxy.
const (
	OriginPolicyRewrite = "rewrite"
	OriginPolicyForward = "forward"
)

// WebSocket cross-message field budget: 0 selects
// DefaultWebSocketCrossMessageFieldLimit. The maximum is the field tail
// package's own ceiling, so a validated value is never clamped.
const (
	DefaultWebSocketCrossMessageFieldLimit = 512
	MaxWebSocketCrossMessageFieldLimit     = extract.FieldTailMaxPathsLimit
)

// Header mode constants for request body scanning.
const (
	HeaderModeSensitive = "sensitive" // full DLP on listed headers; core DLP on other forwarded values
	HeaderModeAll       = "all"       // full DLP except ignore list; core DLP on every forwarded value
)

// MCP tool provenance verification mode constants.
const (
	ProvenanceModePipelock = "pipelock" // pipelock-native Ed25519 verification
	ProvenanceModeSigstore = "sigstore" // Sigstore OIDC verification
	ProvenanceModeAny      = "any"      // accept either
)

// Behavioral baseline seasonality mode constants.
const (
	SeasonalityModeNone    = "none"
	SeasonalityModeLabeled = "labeled"
	SeasonalityModeTime    = "time"
)

// URL scheme constants for validation.
const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"

	// QueryEntropyParamDefaultScheme is the effective scheme for endpoint+param
	// query entropy exclusions when the operator omits scheme.
	QueryEntropyParamDefaultScheme = schemeHTTPS
)

// Output/format constants for configuration defaults.
const (
	DefaultListen    = "127.0.0.1:8888"
	DefaultLogFormat = "json"
	DefaultLogOutput = "stdout"
	OutputFile       = "file"
	OutputBoth       = "both"

	DefaultSizeExemptScanMaxBytes         = 64 * 1024 * 1024
	DefaultSizeExemptScanMaxInflightBytes = 256 * 1024 * 1024
	// DefaultReverseProxyMaxInflightScanBytes limits the buffered request
	// bodies a single reverse-proxy instance can hold while inspecting them.
	// It permits twelve default-sized (16 MiB) uploads at once while keeping the
	// process-wide admission cost bounded.
	DefaultReverseProxyMaxInflightScanBytes = 12 * DefaultRequestBodyBytes

	// DefaultMaxGap is the default maximum number of non-matching tool calls
	// allowed between consecutive steps in a chain pattern.
	DefaultMaxGap = 3

	// HashDefaults is returned by Config.Hash() when no config file was loaded.
	HashDefaults = "defaults"

	// DefaultSyslogTag is the default syslog tag for emitted events.
	DefaultSyslogTag = "pipelock"

	// DefaultCertTTL is the default TLS interception leaf certificate TTL.
	DefaultCertTTL = "24h"

	// EnvLicenseKey is the environment variable for license token override.
	// Takes highest priority over license_file and license_key config fields.
	EnvLicenseKey = "PIPELOCK_LICENSE_KEY"

	// EnvLicenseCRLFile and EnvLicensePublicKey mirror the license verification
	// fallbacks used at startup so runtime license enforcement (the CRL watcher,
	// expiry timer, and reload re-verification, which all read the resolved
	// Config) sees the same revocation list and verifier key. Without folding
	// these in, an env-provided CRL / public key would be honored at startup but
	// invisible to the runtime watcher, leaving a revoked license enforced only
	// until the next restart. Used as a fallback: an inline config value wins.
	EnvLicenseCRLFile   = "PIPELOCK_LICENSE_CRL_FILE"
	EnvLicensePublicKey = "PIPELOCK_LICENSE_PUBLIC_KEY"

	// EnvLicenseRequireIntermediate mirrors license.EnvLicenseRequireIntermediate
	// in the config package so Load() can materialize it into the resolved Config
	// (license_require_intermediate). Re-declared here to avoid an import cycle
	// concern in the env-name table; the canonical name lives in the license
	// package and the two MUST match (asserted by a parity test).
	EnvLicenseRequireIntermediate = "PIPELOCK_LICENSE_REQUIRE_INTERMEDIATE"

	// EnvLicenseCRLMaxAge is the env override for the CRL freshness window
	// (license_crl_max_age), parsed via time.ParseDuration. It bounds how old (by
	// IssuedAt) a signed CRL may be and still be trusted under require-intermediate
	// mode. Unset/empty falls back to the configured field, then DefaultCRLMaxAge.
	EnvLicenseCRLMaxAge = "PIPELOCK_LICENSE_CRL_MAX_AGE"

	// EnvKillSwitchAPIToken is the environment variable for admin API bearer
	// token override. Takes priority over kill_switch.api_token.
	EnvKillSwitchAPIToken = "PIPELOCK_KILLSWITCH_API_TOKEN" //nolint:gosec // env var name, not a credential
)

// SuppressEntry defines a finding suppression rule for false positives.
// Used in pipelock.yaml to suppress specific patterns on specific paths/URLs.
type SuppressEntry struct {
	Rule   string `yaml:"rule"`             // pattern name (required)
	Path   string `yaml:"path"`             // exact path, glob, or URL pattern (required)
	Reason string `yaml:"reason,omitempty"` // human-readable justification
}

// Rules configures community rule bundle loading.
type Rules struct {
	RulesDir            string `yaml:"rules_dir"`
	MinConfidence       string `yaml:"min_confidence"`
	IncludeExperimental bool   `yaml:"include_experimental"`
	AllowDegraded       bool   `yaml:"allow_degraded" json:"-"`
	TrustEmbeddedKeys   bool   `yaml:"trust_embedded_keys"`
	// AllowUnversionedBundleLoad defaults to true, so builds that cannot prove
	// their version load min_pipelock bundles with a warning. Set it to false to
	// retain the strict refusal for an unprovable version.
	AllowUnversionedBundleLoad bool         `yaml:"allow_unversioned_bundle_load"`
	Disabled                   []string     `yaml:"disabled"`
	TrustedKeys                []TrustedKey `yaml:"trusted_keys"`
	DegradedBundles            []string     `yaml:"-" json:"-"`
}

// TrustedKey is a named Ed25519 public key for verifying third-party bundles.
// When Tier is set, this key is bound to that tier - bundles signed by this
// key must declare the matching tier, preventing key-swap attacks.
type TrustedKey struct {
	Name           string `yaml:"name"`
	PublicKey      string `yaml:"public_key"` // 64 lowercase hex chars
	Tier           string `yaml:"tier,omitempty"`
	MLDSAPublicKey string `yaml:"mldsa_public_key,omitempty" json:",omitempty"`
}

// WatchPath is a single file_sentry watch entry. YAML accepts either a bare
// string ("/foo") for the default behavior, or a mapping
// ({path: "/foo", required: true}) when the operator wants Arm() to return
// an error for a skipped subtree beneath that root in best-effort mode.
//
// Required=true makes Arm() return an error when it cannot watch the root or
// any of its descendants, even when best_effort is set.
type WatchPath struct {
	Path     string `yaml:"path"`
	Required bool   `yaml:"required"`
}

// FileSentry configures real-time filesystem monitoring for agent processes.
// Detects secrets written to disk by agent subprocesses that bypass
// the MCP tool call path. Applies to subprocess MCP mode only.
type FileSentry struct {
	Enabled        bool        `yaml:"enabled"`
	BestEffort     bool        `yaml:"best_effort"` // keep accessible paths armed when a root or subtree cannot be watched
	WatchPaths     []WatchPath `yaml:"watch_paths"`
	ScanContent    *bool       `yaml:"scan_content"`    // nil = default true
	IgnorePatterns []string    `yaml:"ignore_patterns"` // glob patterns to skip
	// Action selects the enforcement response when an agent-attributed write
	// matches a DLP pattern. "warn" logs the finding and records a metric
	// (current default). "block" additionally cancels the proxy context so the
	// MCP child terminates, preventing the agent from continuing after a
	// detected leak. Non-agent writes (editor saves, build output) never
	// trigger the block path. Empty normalizes to "warn".
	Action string `yaml:"action"`

	// MaxFileBytes caps the size of a watched file the content scanner will
	// read. Files larger than this are skipped to bound memory use, but the
	// skip is surfaced via the watcher's error callback rather than silently
	// dropped, so an operator can see that an oversized file went uninspected.
	// Zero (the default) means the built-in default (10 MiB). Negative is
	// rejected at validation time.
	MaxFileBytes int64 `yaml:"max_file_bytes"`
}

// Sandbox configures process containment for child processes.
// Sandbox config is startup-only and reload-immutable: changing these
// values in a config reload has no effect on an already-running sandbox.
type Sandbox struct {
	Enabled          bool   `yaml:"enabled"`
	Strict           bool   `yaml:"strict"`      // error if any containment layer is unavailable
	BestEffort       bool   `yaml:"best_effort"` // advisory network override when namespace isolation is unavailable
	BestEffortReason string `yaml:"best_effort_reason" json:"-"`
	// BestEffortExpiry bounds admission only: it never terminates an already
	// running child, and each later launch must be authorized again. Configuration
	// uses RFC3339 so mutable filesystem metadata cannot renew an authorization,
	// and it may lie at most MaxBestEffortConfigHorizon after validation time so
	// one edit cannot authorize the override for a year.
	BestEffortExpiry string             `yaml:"best_effort_expiry" json:"-"`
	Workspace        string             `yaml:"workspace"` // agent working dir; resolved to absolute at startup
	FS               *SandboxFilesystem `yaml:"filesystem"`
}

// AgentSandboxOverride controls per-agent sandbox settings.
// Nil pointer fields mean "inherit from global sandbox config."
// Scoped to mcp proxy --agent and agent listeners. pipelock sandbox
// CLI does not support per-agent resolution.
type AgentSandboxOverride struct {
	Enabled    *bool `yaml:"enabled,omitempty"`
	Strict     *bool `yaml:"strict,omitempty"`
	BestEffort *bool `yaml:"best_effort,omitempty"`
	// BestEffortReason and BestEffortExpiry carry the same authorization the
	// top-level sandbox block requires. A profile that enables best_effort
	// must supply both here; it never inherits them from the top level, so
	// one profile's override cannot ride on another authorization's reason
	// and expiry. The same RFC3339 and horizon rules apply.
	BestEffortReason string             `yaml:"best_effort_reason,omitempty" json:"-"`
	BestEffortExpiry string             `yaml:"best_effort_expiry,omitempty" json:"-"`
	Workspace        string             `yaml:"workspace,omitempty"`
	FS               *SandboxFilesystem `yaml:"filesystem,omitempty"`
}

// SandboxFilesystem overrides the default Landlock policy. If nil, the
// sandbox uses the default workspace and runtime grants.
//
// Landlock is an allowlist model. Execute access is bundled with read
// (RODirs grants execute). RWDirs grants full access including execute.
// There is no separate allow_exec field - writable dirs are executable.
type SandboxFilesystem struct {
	AllowRead  []string `yaml:"allow_read"`
	AllowWrite []string `yaml:"allow_write"`
}

// RequestPolicy configures explicit outbound API operation safety rails. It is
// an allow-by-default deny-list: a request forwards unless a rule matches.
// Gated by its own Enabled flag, independent of request_body_scanning - it
// composes with the learn-lock contract gate (a ratified allowlist) and with
// DLP, and is neither. See the request-policy operation-rails design.
type RequestPolicy struct {
	Enabled               bool                 `yaml:"enabled"`
	OnParseError          string               `yaml:"on_parse_error"`          // block (default) | warn | allow
	OnOpaqueOperation     string               `yaml:"on_opaque_operation"`     // block (default) | warn | allow
	OnUndecodableEncoding string               `yaml:"on_undecodable_encoding"` // block (default) | warn | allow
	Rules                 []RequestPolicyRule  `yaml:"rules"`
	Batch                 []RequestPolicyBatch `yaml:"batch"` // JSON batch endpoints whose sub-requests are evaluated recursively
}

// RequestPolicyBatch declares a JSON batch endpoint whose request body wraps
// multiple sub-requests, each carrying its own method, URL, and body. When a
// request matches Route, request_policy parses the envelope and evaluates every
// sub-request (effective method / normalized path / body operations) against
// the full rule set, so a dangerous operation cannot evade a rule by being
// wrapped in a batch. The envelope field names default to the common OData-style
// JSON batch shape (requests[].{method,url,body}); override them for a
// differently shaped envelope. No provider-specific values appear in code: the
// operator names the host and path of the batch endpoint here.
type RequestPolicyBatch struct {
	Route          RequestPolicyRoute `yaml:"route"`
	RequestsField  string             `yaml:"requests_field"`   // JSON field holding the sub-request array; default "requests"
	MethodField    string             `yaml:"method_field"`     // sub-request method field; default "method"
	URLField       string             `yaml:"url_field"`        // sub-request URL/path field; default "url"
	BodyField      string             `yaml:"body_field"`       // sub-request body field; default "body"
	MaxSubRequests int                `yaml:"max_sub_requests"` // cap on sub-requests evaluated per batch; default 64
}

// RequestPolicyRule is one operation safety rail. It matches on route (host /
// method / path / content type) and, optionally, on a GraphQL operation
// predicate. Action is per-rule (block or warn) - there is deliberately no
// section-level default_action knob, so the section can never be configured
// into default-deny.
type RequestPolicyRule struct {
	Name          string                      `yaml:"name"`   // bounded, metric-label-safe identifier
	Action        string                      `yaml:"action"` // block | warn
	Shadow        bool                        `yaml:"shadow"` // log the would-be action, forward anyway
	Route         RequestPolicyRoute          `yaml:"route"`
	GraphQL       *RequestPolicyGraphQL       `yaml:"graphql,omitempty"`       // optional GraphQL operation predicate
	Discriminator *RequestPolicyDiscriminator `yaml:"discriminator,omitempty"` // optional JSON discriminator-field predicate
	Except        *RequestPolicyException     `yaml:"except,omitempty"`        // exact JSON values that exempt this block rule
	Reason        string                      `yaml:"reason"`                  // operator-facing explanation (never logged with content)
}

// RequestPolicyException exempts a block by an exact top-level JSON string or
// a time-bounded exact request. The two modes cannot be combined. Unreadable
// bodies never exempt the request.
type RequestPolicyException struct {
	Field    string                      `yaml:"field"`
	Values   []string                    `yaml:"values"`
	Requests []RequestPolicyExactRequest `yaml:"requests,omitempty"`
}

// RequestPolicyExactRequest exempts only the approved HTTPS URL, HTTP method,
// and complete JSON body bytes until ExpiresAt. Other security checks still run.
type RequestPolicyExactRequest struct {
	URL        string `yaml:"url"`
	Method     string `yaml:"method"`
	BodySHA256 string `yaml:"body_sha256"`
	ExpiresAt  string `yaml:"expires_at"`
	Owner      string `yaml:"owner"`
	Reason     string `yaml:"reason"`
}

// RequestPolicyRoute selects which requests a rule applies to. An empty
// constraint matches any value for that dimension; a request matches the route
// only when every non-empty constraint is satisfied. Within a single dimension
// (e.g. multiple hosts, or path_prefixes plus path_patterns) matching is OR.
type RequestPolicyRoute struct {
	Hosts        []string `yaml:"hosts"`         // exact host or *.suffix wildcard
	Methods      []string `yaml:"methods"`       // HTTP verbs; normalized to uppercase
	PathPrefixes []string `yaml:"path_prefixes"` // literal prefixes of the normalized path
	PathPatterns []string `yaml:"path_patterns"` // RE2 patterns against the normalized path
	ContentTypes []string `yaml:"content_types"` // media types (parameters stripped)
}

// RequestPolicyGraphQL is an optional operation predicate applied after the
// route matches. A request matches the predicate when any extracted operation
// satisfies it: the operation kind is in OperationTypes (when set) and one of
// its resolved root field names matches a RootFieldPatterns regex (when set).
// At least one of the two must be set. Matching evaluates every operation in a
// document or batch, never just the first.
type RequestPolicyGraphQL struct {
	OperationTypes    []string `yaml:"operation_types"`     // query | mutation | subscription
	RootFieldPatterns []string `yaml:"root_field_patterns"` // RE2 patterns against resolved root field names
}

// RequestPolicyDiscriminator is an optional JSON discriminator-field predicate
// applied after the route matches. The request body is parsed as JSON and the
// top-level Field is looked up: a string value is matched against ValuePatterns
// (the predicate matches when any pattern matches); a present but non-string
// value, or a non-object top-level body, is opaque and fails closed per
// request_policy.on_opaque_operation; an absent field does not match (the
// allow-by-default rail forwards unless another rule matches). Invalid JSON is
// handled as a parse error per request_policy.on_parse_error. This first cut
// addresses only top-level fields; nested paths are a deliberate future
// extension and a dotted Field is treated as a single literal key today.
type RequestPolicyDiscriminator struct {
	Field         string   `yaml:"field"`          // top-level JSON object key carrying the operation discriminator
	ValuePatterns []string `yaml:"value_patterns"` // RE2 patterns matched against the string value at Field
}

// Config is the top-level Pipelock configuration.
type Config struct {
	Version                  int                     `yaml:"version"`
	Mode                     string                  `yaml:"mode"`           // strict, balanced, audit
	Enforce                  *bool                   `yaml:"enforce"`        // nil = true (default); false = detect & log without blocking
	ExplainBlocks            *bool                   `yaml:"explain_blocks"` // nil = false (default); true = include hints in block responses
	APIAllowlist             []string                `yaml:"api_allowlist"`
	Suppress                 []SuppressEntry         `yaml:"suppress"`
	FetchProxy               FetchProxy              `yaml:"fetch_proxy"`
	ForwardProxy             ForwardProxy            `yaml:"forward_proxy"`
	EgressProxy              EgressProxy             `yaml:"egress_proxy,omitempty" json:"EgressProxy,omitzero"`
	WebSocketProxy           WebSocketProxy          `yaml:"websocket_proxy"`
	DLP                      DLP                     `yaml:"dlp"`
	CanaryTokens             CanaryTokens            `yaml:"canary_tokens"`
	ResponseScanning         ResponseScanning        `yaml:"response_scanning"`
	MCPInputScanning         MCPInputScanning        `yaml:"mcp_input_scanning"`
	MCPToolScanning          MCPToolScanning         `yaml:"mcp_tool_scanning"`
	MCPDoor                  MCPDoor                 `yaml:"mcp_door" json:"MCPDoor,omitzero"`
	MCPIdentities            []MCPIdentity           `yaml:"mcp_identities" json:"MCPIdentities,omitempty"`
	MCPDataClassLabels       MCPDataClassLabels      `yaml:"mcp_data_class_labels" json:"-"`
	MCPToolPolicy            MCPToolPolicy           `yaml:"mcp_tool_policy"`
	Defer                    DeferConfig             `yaml:"defer"`
	GitProtection            GitProtection           `yaml:"git_protection"`
	Logging                  LoggingConfig           `yaml:"logging"`
	SessionProfiling         SessionProfiling        `yaml:"session_profiling"`
	AdaptiveEnforcement      AdaptiveEnforcement     `yaml:"adaptive_enforcement"`
	MCPSessionBinding        MCPSessionBinding       `yaml:"mcp_session_binding"`
	RequestBodyScanning      RequestBodyScanning     `yaml:"request_body_scanning"`
	RequestPolicy            RequestPolicy           `yaml:"request_policy"`
	KillSwitch               KillSwitch              `yaml:"kill_switch"`
	HealthWatchdog           HealthWatchdog          `yaml:"health_watchdog" json:"-"` // operational liveness, excluded from canonical policy hash
	Sentry                   SentryConfig            `yaml:"sentry"`
	MetricsListen            string                  `yaml:"metrics_listen"`       // separate listen address for /metrics and /stats
	Containment              ContainmentConfig       `yaml:"containment" json:"-"` // containment service listener policy, excluded from request-policy hash
	Emit                     EmitConfig              `yaml:"emit"`
	ToolChainDetection       ToolChainDetection      `yaml:"tool_chain_detection"`
	MCPWSListener            MCPWSListener           `yaml:"mcp_ws_listener"`
	TLSInterception          TLSInterception         `yaml:"tls_interception"`
	CrossRequestDetection    CrossRequestDetection   `yaml:"cross_request_detection"`
	ReverseProxy             ReverseProxy            `yaml:"reverse_proxy"`
	ScanAPI                  ScanAPI                 `yaml:"scan_api"`
	AddressProtection        AddressProtection       `yaml:"address_protection"`
	SeedPhraseDetection      SeedPhraseDetection     `yaml:"seed_phrase_detection"`
	Rules                    Rules                   `yaml:"rules"`
	FileSentry               FileSentry              `yaml:"file_sentry"`
	Sandbox                  Sandbox                 `yaml:"sandbox"`
	FlightRecorder           FlightRecorder          `yaml:"flight_recorder"`
	EvidenceProvenance       EvidenceProvenance      `yaml:"evidence_provenance" json:"-"`          // startup-only private commitment keyring; no producer consumes it yet
	DashboardSnapshot        DashboardSnapshot       `yaml:"dashboard_snapshot,omitempty" json:"-"` // operational dashboard read-model snapshot, excluded from canonical policy hash
	MCPBinaryIntegrity       MCPBinaryIntegrity      `yaml:"mcp_binary_integrity"`
	MCPToolProvenance        MCPToolProvenance       `yaml:"mcp_tool_provenance"`
	BehavioralBaseline       BehavioralBaseline      `yaml:"behavioral_baseline"`
	Airlock                  Airlock                 `yaml:"airlock"`
	BrowserShield            BrowserShield           `yaml:"browser_shield"`
	MediaPolicy              MediaPolicy             `yaml:"media_policy"`
	A2AScanning              A2AScanning             `yaml:"a2a_scanning"`
	Taint                    TaintConfig             `yaml:"taint"`
	MediationEnvelope        MediationEnvelope       `yaml:"mediation_envelope"`
	Redaction                redact.Config           `yaml:"redaction"`
	Learn                    Learn                   `yaml:"learn"`
	Guard                    Guard                   `yaml:"guard" json:"-"`      // startup-only guard declaration, projected into the canonical hash only when non-empty
	LearnLock                LearnLock               `yaml:"learn_lock" json:"-"` // operational lock-runtime config, excluded from canonical policy hash
	Conductor                Conductor               `yaml:"conductor" json:"-"`  // follower control-plane config, excluded from canonical policy hash
	Agents                   map[string]AgentProfile `yaml:"agents,omitempty"`
	DefaultAgentIdentity     string                  `yaml:"default_agent_identity,omitempty"`             // operator-configured agent name used when no stronger identity source resolves the caller
	BindDefaultAgentIdentity bool                    `yaml:"bind_default_agent_identity,omitempty"`        // when true, ignore self-declared header/query identities and bind requests to default_agent_identity
	LicenseKey               string                  `yaml:"license_key,omitempty"`                        // signed license token (from pipelock license issue)
	LicenseFile              string                  `yaml:"license_file,omitempty"`                       // path to file containing the license token (read at startup)
	LicenseCRLFile           string                  `yaml:"license_crl_file,omitempty" json:"-"`          // path to signed license revocation list (read at startup)
	LicenseIntermediateFile  string                  `yaml:"license_intermediate_file,omitempty" json:"-"` // path to root-signed intermediate license-signing certificate

	// Global wording policy; other scanner families remain independent.
	PromptInjectionDetection *PromptInjectionDetection `yaml:"prompt_injection_detection,omitempty" json:",omitempty"`

	// LicenseRequireIntermediate, when true, refuses any license that is not
	// validated through a root-certified intermediate (the offline-root PKI
	// tier). A *bool distinguishes omitted (nil -> env fallback, default false)
	// from an explicit false. Excluded from the canonical policy hash: it is a
	// license-trust knob, not effective request policy.
	LicenseRequireIntermediate *bool `yaml:"license_require_intermediate,omitempty" json:"-"`
	// LicenseCRLMaxAge is the CRL freshness window (IssuedAt-age) as a duration
	// string (e.g. "25h"). Consulted only under require-intermediate mode. Empty /
	// omitted / non-positive falls back to DefaultCRLMaxAge — a configured value
	// can never DISABLE the freshness check. Excluded from the canonical policy
	// hash: it is a license-trust knob, not effective request policy.
	LicenseCRLMaxAge          string             `yaml:"license_crl_max_age,omitempty" json:"-"`
	LicenseMLDSAPublicKeyFile string             `yaml:"license_mldsa_public_key_file,omitempty" json:"-"`
	LicenseMLDSARoots         []*pqsig.PublicKey `yaml:"-" json:"-"`
	LicensePublicKey          string             `yaml:"license_public_key,omitempty"` // hex-encoded Ed25519 public key for license verification (dev builds only)
	Internal                  []string           `yaml:"internal"`
	TrustedDomains            []string           `yaml:"trusted_domains"` // domains exempt from SSRF internal-IP check (wildcard supported)
	DestinationGrants         []DestinationGrant `yaml:"destination_grants" json:"DestinationGrants,omitempty"`
	SSRF                      SSRF               `yaml:"ssrf"`
	DNS                       DNS                `yaml:"dns"`

	// LicenseExpiresAt, LicenseIssuedAt, and LicenseTier are claims from the
	// verified license token, populated at runtime. They are used for expiry
	// enforcement and lifetime-aware warning messages, never parsed from YAML.
	// A zero expiry means perpetual.
	LicenseExpiresAt int64  `yaml:"-"`
	LicenseIssuedAt  int64  `yaml:"-" json:"-"`
	LicenseTier      string `yaml:"-" json:"-"`
	// LicenseID and CRL metadata are runtime-derived from the verified
	// license token and CRL. They are excluded from policy serialization.
	LicenseID               string `yaml:"-" json:"-"`
	LicenseCRLExpiresAt     int64  `yaml:"-" json:"-"`
	LicenseCRLSHA256        string `yaml:"-" json:"-"`
	LicenseRevoked          bool   `yaml:"-" json:"-"`
	LicenseRevocationReason string `yaml:"-" json:"-"`
	// LicenseAgentsFeature is true only after runtime license verification
	// accepted FeatureAgents. Core code uses this to avoid applying named-agent
	// paid overrides when enterprise license hooks are absent.
	LicenseAgentsFeature bool `yaml:"-" json:"-"`
	// LicenseDisabledAgents records the named agent profiles the license
	// gate removed, keyed by profile name with the listeners each declared,
	// and LicenseDisabledReason says why the gate removed them. Both are set
	// only by the enterprise license gate and are never read from YAML.
	// Validation consults them solely to name the real cause when another
	// setting refers to a profile that was disabled; they never make a
	// disabled profile count as declared.
	LicenseDisabledAgents map[string][]string `yaml:"-" json:"-"`
	LicenseDisabledReason string              `yaml:"-" json:"-"`
	// hasStrictAgentInheritingRequestLimit remembers whether the loaded YAML
	// declared any strict agent profile without its own rate_limit block before
	// EnforceLicenseGate could strip unlicensed named profiles.
	hasStrictAgentInheritingRequestLimit bool
	LicenseIntermediateCert              []byte `yaml:"-" json:"-"`
	// LicenseIntermediateLoadError records a configured cert file that could
	// not be loaded. LicenseIntermediateCert stays non-empty in that state so
	// verification fails closed instead of silently downgrading to root-only.
	LicenseIntermediateLoadError string `yaml:"-" json:"-"`
	// LicenseRequireIntermediateResolved is the effective require-intermediate
	// value after folding the env (EnvLicenseRequireIntermediate) under the
	// config field. Runtime consumers (CRL watcher, reload classifier) read this
	// so they see the same require-mode the startup gate did — the env must be
	// materialized here or a reload would miss a require-mode change. Set by
	// Load(); false for Defaults().
	LicenseRequireIntermediateResolved bool `yaml:"-" json:"-"`
	// LicenseRequireIntermediateEnvError records a malformed
	// EnvLicenseRequireIntermediate value. The free proxy must NOT crash on it
	// (never gate detection behind a license), so Load surfaces it as a validate
	// WARNING and treats require as false; paid surfaces fail closed at their own
	// verify call.
	LicenseRequireIntermediateEnvError string `yaml:"-" json:"-"`
	// LicenseCRLMaxAgeResolved is the effective CRL freshness window after folding
	// the env (EnvLicenseCRLMaxAge) over the config field and clamping a
	// missing/non-positive value to DefaultCRLMaxAge. Runtime consumers (CRL
	// watcher, reload classifier, status, doctor) read this so they see the same
	// window the startup gate uses. Set by Load(); DefaultCRLMaxAge for Defaults().
	LicenseCRLMaxAgeResolved time.Duration `yaml:"-" json:"-"`
	// LicenseCRLMaxAgeError records a malformed license_crl_max_age value (config
	// field or EnvLicenseCRLMaxAge). The free proxy must NOT crash on it; Load
	// surfaces it as a validate WARNING and clamps the resolved window to
	// DefaultCRLMaxAge (never to "no freshness check").
	LicenseCRLMaxAgeError string `yaml:"-" json:"-"`

	// NewToolActionAliasWarning records a one-time load-time notice when a
	// config used the deprecated mcp_tool_scanning.new_tool_action alias
	// instead of new_tool_admission. Set by reconcileNewToolAdmissionAlias,
	// surfaced by validateMCPToolScanning, and excluded from the canonical
	// policy hash since it describes how the operator spelled an unchanged
	// effective policy, not the policy itself.
	NewToolActionAliasWarning string `yaml:"-" json:"-"`

	// rawBytes stores the original config file bytes for deterministic hashing.
	// Not serialized to YAML. Set by Load(), nil for Defaults().
	rawBytes []byte `yaml:"-"`

	// Load-time advisories only; never participate in effective policy identity.
	mcpCompatibilityWarnings []Warning

	// inactiveLanguageRules holds shipped wording rules found in this config
	// that don't run because the config doesn't ask for the built-in rules.
	inactiveLanguageRules []ResponseScanPattern

	// Expired scanner declarations retained only for lifecycle diagnostics.
	lapsedScannerExceptions []Warning

	// allowEphemeralListeners is test-only provenance for in-process runtime
	// harnesses that need the kernel to choose collision-free ports. Operator
	// YAML can never set it.
	allowEphemeralListeners bool `yaml:"-"`

	// canonicalHashCache memoises CanonicalPolicyHash() so repeated calls
	// on the same *Config value do not re-walk and re-marshal the struct.
	// Unexported - json.Marshal skips it, yaml does not see it, and test
	// helpers that build fresh Config values always start with a nil
	// pointer (lazy-initialised on first hash read). The field is a
	// pointer rather than an embedded atomic.Value so that struct copies
	// (e.g., Config.Clone's `clone := *c`) duplicate the pointer only -
	// atomic.Value forbids copying after first use, and every caller that
	// wants a fresh cache explicitly reassigns the pointer. Config
	// instances are treated as immutable after Load(); any mutation after
	// a hash has been computed will return a stale value.
	canonicalHashCache *canonicalHashCacheHolder `yaml:"-"`

	// canonicalRedactionKeyCache memoises CanonicalRedactionKey() the same way
	// canonicalHashCache memoises CanonicalPolicyHash(): the canonical redaction
	// key requires a YAML round-trip + JSON marshal that is allocation-heavy and
	// recomputed on the request-body hot path. Same immutability and copy
	// semantics as canonicalHashCache - a fresh holder is installed on
	// Defaults(), Load(), and Clone().
	canonicalRedactionKeyCache *canonicalHashCacheHolder `yaml:"-"`

	// runtimeConfigDir anchors lazy credential reads to the config source.
	runtimeConfigDir string `yaml:"-"`

	// resolvedKillSwitchAPIToken stores the effective admin API token after
	// runtime env/YAML resolution. It is deliberately unexported so env-sourced
	// secret material is available to runtime wiring without entering YAML,
	// JSON support output, or canonical policy hashes.
	resolvedKillSwitchAPIToken    string `yaml:"-"`
	killSwitchAPITokenWasResolved bool   `yaml:"-"`
}

const (
	// ConductorStaleStrictDenyAll is the fail-closed stale-bundle behavior.
	ConductorStaleStrictDenyAll = "strict_deny_all"

	// ConductorStaleContinueLastKnownGood is an operator override that keeps
	// the last bundle active after the grace window. Validation permits it but
	// emits an advisory warning because it weakens the fail-closed default.
	ConductorStaleContinueLastKnownGood = "continue_last_known_good"
)

// Conductor configures follower-side participation in a Conductor-managed
// fleet. It is local control-plane plumbing, not scanner policy, and is
// excluded from CanonicalPolicyHash.
type Conductor struct {
	Enabled      bool   `yaml:"enabled"`
	ConductorURL string `yaml:"conductor_url"`
	OrgID        string `yaml:"org_id"`
	FleetID      string `yaml:"fleet_id"`
	InstanceID   string `yaml:"instance_id"`
	// Labels are the follower's self-declared audience labels (e.g.
	// {ring: canary}). The leader targets policy bundles and rollback
	// authorizations at a subset of followers by audience labels; a follower
	// only accepts a label-scoped bundle/rollback when every audience label key
	// matches this map (see conductor.Audience.Matches). Restart-only, like the
	// rest of the conductor block: the forward and rollback appliers capture
	// these labels at startup, so changing them requires a restart, not a hot
	// reload (conductorRuntimeChanged forces conductor settings to be
	// restart-only).
	Labels                        map[string]string    `yaml:"labels"`
	TrustRosterPath               string               `yaml:"trust_roster_path"`
	TrustRosterRootFingerprint    string               `yaml:"trust_roster_root_fingerprint"`
	TrustRosterRootMLDSAPublicKey string               `yaml:"trust_roster_root_mldsa_public_key"`
	ServerCAFile                  string               `yaml:"server_ca_file"`
	ClientCertPath                string               `yaml:"client_cert_path"`
	ClientKeyPath                 string               `yaml:"client_key_path"`
	BundleCacheDir                string               `yaml:"bundle_cache_dir"`
	DurableAuditQueueDir          string               `yaml:"durable_audit_queue_dir"`
	DurableAuditQueueKeyring      string               `yaml:"durable_audit_queue_keyring"`
	EnrollmentTokenPath           string               `yaml:"enrollment_token_path"`
	AuditSigningKeyID             string               `yaml:"audit_signing_key_id"`
	AuditMLDSASigningKeyPath      string               `yaml:"audit_mldsa_signing_key_path"`
	RecorderKeyID                 string               `yaml:"recorder_key_id"`
	PollInterval                  string               `yaml:"poll_interval"`
	HonorRemoteKillSwitch         bool                 `yaml:"honor_remote_kill_switch"`
	EmergencyStream               *bool                `yaml:"emergency_stream"`
	CreatedSkewSeconds            int                  `yaml:"created_skew_seconds"`
	MaxMinVersionMajorSkew        int                  `yaml:"max_min_version_major_skew"`
	MaxMinVersionMinorSkew        int                  `yaml:"max_min_version_minor_skew"`
	MaxCapabilityThreshold        int                  `yaml:"max_capability_threshold"`
	StalePolicy                   ConductorStalePolicy `yaml:"stale_policy"`
}

// ConductorStalePolicy controls local behavior after the active bundle expires.
type ConductorStalePolicy struct {
	GraceMultiplier int    `yaml:"grace_multiplier"`
	AfterGrace      string `yaml:"after_grace"`
}

// MCPInputScanning configures scanning of MCP JSON-RPC requests going from
// the agent (client) to the MCP server. Catches secrets in tool arguments
// and injection patterns forwarded to untrusted servers.
type MCPInputScanning struct {
	Enabled      bool   `yaml:"enabled"`
	Action       string `yaml:"action"`         // warn, block
	OnParseError string `yaml:"on_parse_error"` // block (default), forward
	// ResponseTimeoutSeconds is an optional per-read timeout (in seconds) for
	// the wrapped MCP server's response stream. When set to a positive value,
	// the proxy emits a JSON-RPC error (-32000 "upstream response timeout")
	// if no complete response message arrives from the upstream within this
	// window, instead of the agent hanging. The deadline is per response
	// message and resets as each arrives, so a steady stream is not severed;
	// set it above the slowest legitimate tool latency. Applies to the stdio
	// subprocess proxy (RunProxy, incl. sandbox) and the stdio-to-HTTP bridge
	// (RunHTTPForward); the HTTP reverse-proxy listener uses its own HTTP
	// timeouts. On the subprocess proxy a timeout terminates the hung child; on
	// the bridge it fails the affected request closed and the session
	// continues. Default 0 = disabled, preserving current behavior. Consumed
	// independently of Enabled.
	ResponseTimeoutSeconds int `yaml:"response_timeout_seconds"`
}

// MCPToolScanning configures scanning of tools/list responses. It tracks
// definition hashes to detect rug pulls and checks tool names for lookalikes.
// The built-in phrase rules for descriptions and parameter names run only when
// prompt_injection_detection asks for them. An operator's response rules and
// other publishers' tool rules read tool text without that.
type MCPToolScanning struct {
	// ApprovedDefinitions maps explicit listener server names to tool names and full definition digests.
	ApprovedDefinitions map[string]map[string]string `yaml:"approved_definitions,omitempty" json:"ApprovedDefinitions,omitempty"`
	Enabled             bool                         `yaml:"enabled"`
	Action              string                       `yaml:"action"`       // warn, block
	DetectDrift         bool                         `yaml:"detect_drift"` // rug pull detection
	// NewToolAdmission governs baseline ADMISSION of a tool NAME that was
	// absent from an already-established drift baseline, as distinct from
	// the response VERDICT on a changed definition of an already-known name,
	// which Action already governs. Omitted, YAML null/blank, and explicit
	// "admit" preserve pre-existing behavior: a new tool is still admitted
	// into the baseline on first sighting, reported only as a non-blocking
	// observation. This keeps every existing deployment's posture unchanged
	// by default, because a malicious upstream evading drift by adding a
	// brand-new tool name (rather than editing an approved one) is a
	// newly-identified gap, not something any current config already
	// assumed was covered. Explicit "withhold" withholds a newly-visible
	// name from the baseline instead of promoting it, and reports it as
	// drift on every later tools/list until an authorized operator
	// re-baseline (listener_drift_reset_file) admits it. It never affects
	// the very first tools/list a listener ever receives, which establishes
	// the baseline.
	// json:"NewToolAction" pins the canonical JSON key to the pre-rename
	// spelling so policySemanticView can keep CanonicalPolicyHash stable
	// across the new_tool_action -> new_tool_admission rename; the value
	// vocabulary is mapped back to warn|block on the canonical view copy
	// only (see policySemanticView).
	NewToolAdmission string `yaml:"new_tool_admission" json:"NewToolAction"` // admit, withhold
	// NewToolAction is a deprecated alias for NewToolAdmission using the
	// older warn|block spelling (warn -> admit, block -> withhold), kept so
	// existing configs keep parsing under strict YAML decoding. Reconciled
	// into NewToolAdmission by reconcileNewToolAdmissionAlias during Load,
	// which also zeroes this field afterward; do not read it directly.
	// Setting both new_tool_admission and new_tool_action is a config error.
	// json:"-" keeps the alias out of the canonical hash entirely.
	NewToolAction string `yaml:"new_tool_action,omitempty" json:"-"` // deprecated alias: warn, block
	// json:"-" because this is an operator control-file location, not
	// request-time policy: it changes how an authorized operator re-baselines
	// state, not what Pipelock decides for a scanned request. The file carries
	// a signed delegation; its owner and mode do not confer authority.
	ListenerDriftResetFile string `yaml:"listener_drift_reset_file" json:"-"`
	// ListenerDriftResetAuthorityPublicKeyFile is the public half of an
	// mcp-reset-authority key. Its private half never enters the proxy.
	ListenerDriftResetAuthorityPublicKeyFile string `yaml:"listener_drift_reset_authority_public_key_file" json:"-"`
	// ListenerDriftResetAuthorityPublicKey is the immutable parsed key pinned
	// during validation. Runtime builders must not reopen the path above.
	ListenerDriftResetAuthorityPublicKey ed25519.PublicKey `yaml:"-" json:"-"`
	// ListenerDriftResetAuthorityMLDSAPublicKeyFile holds an ML-DSA-87 public key
	// in hex. When set, a delegation needs both signatures.
	ListenerDriftResetAuthorityMLDSAPublicKeyFile string `yaml:"listener_drift_reset_authority_mldsa_public_key_file,omitempty" json:"-"`
	// ListenerDriftResetAuthorityMLDSAKey is parsed from it during validation.
	ListenerDriftResetAuthorityMLDSAKey *pqsig.PublicKey `yaml:"-" json:"-"`
	// ListenerDriftResetTarget is the stable listener identity a delegation
	// must bind before it may re-baseline this upstream inventory.
	ListenerDriftResetTarget string `yaml:"listener_drift_reset_target" json:"-"`
	// AcknowledgedFindings are reviewed, expiring operator acknowledgments of
	// every occurrence of one finding in one exact tool definition from one
	// configured server. Omitted or empty acknowledges nothing.
	AcknowledgedFindings []MCPAcknowledgedFinding `yaml:"acknowledged_findings" json:"AcknowledgedFindings,omitempty"`
	// AcknowledgmentKey names the deployment-held secret that keys every
	// acknowledgment's server_binding_hmac: "${ENV_VAR}" or
	// "file:/absolute/path" (mode 0600 or stricter, no symlinks). A literal
	// value is refused because it would sit beside the entries it protects.
	// Required when acknowledged_findings is not empty.
	AcknowledgmentKey string `yaml:"acknowledgment_key" json:"-"`
	// AcknowledgmentKeyBytes is the key resolved and pinned during
	// validation. Runtime builders must not resolve the source again.
	AcknowledgmentKeyBytes []byte `yaml:"-" json:"-"`
}

// MCPDataClassLabels reserves the config surface for DLP-derived MCP receipt
// data-class labels. This foundation intentionally does not wire derivation or
// populate receipt fields; enabling this section has no runtime effect until
// that follow-up lands. Later derivation must synthesize labels from scanner
// findings only, never parse them from agent payloads. Unknown, truncated, or
// uncertain output is classified as "secret" fail-closed.
type MCPDataClassLabels struct {
	Enabled      bool   `yaml:"enabled"`
	UnknownClass string `yaml:"unknown_class"` // reserved fail-closed label; must be "secret" in this foundation slice
}

// MCPResponseServerTrust assigns a response trust class to one named MCP
// server. The server name must match the proxy's --server-name value.
type MCPResponseServerTrust struct {
	// PartialNetworkResults has no effect and is accepted for older configs.
	// Listings it applied to are delivered whole.
	PartialNetworkResults bool   `yaml:"partial_network_results,omitempty" json:",omitempty"`
	Server                string `yaml:"server"`
	Trust                 string `yaml:"trust"` // untrusted, reasoning
}

// RedirectProfile defines a local executable to invoke when a tool call
// is redirected instead of blocked. The redirect handler receives the
// original tool arguments and returns output that pipelock wraps as a
// synthetic MCP success response.
type RedirectProfile struct {
	Exec         []string `yaml:"exec"`           // command + args (e.g. ["/proc/self/exe", "internal-redirect", "fetch-proxy"])
	Reason       string   `yaml:"reason"`         // human-readable justification for redirect
	PreserveArgv bool     `yaml:"preserve_argv"`  // pass original tool arguments to handler
	MatchAbsPath bool     `yaml:"match_abs_path"` // require absolute path in exec[0]
}

// DeferResolverProfile defines a local executable that can resolve a held
// per-action defer decision from minimized metadata.
type DeferResolverProfile struct {
	Exec         []string `yaml:"exec"`         // command + args
	Reason       string   `yaml:"reason"`       // human-readable justification
	IncludeArgs  bool     `yaml:"include_args"` // opt in to passing raw tool arguments in the manifest
	MatchAbsPath bool     `yaml:"match_abs_path"`
}

// MCPToolPolicy configures pre-execution policy checking on MCP tool calls.
// Rules match tool names and argument patterns to block or warn on dangerous
// operations before they reach the MCP server.
type MCPToolPolicy struct {
	Enabled               bool                            `yaml:"enabled"`
	Action                string                          `yaml:"action"` // warn, block, redirect, defer (default for rules without override)
	Rules                 []ToolPolicyRule                `yaml:"rules"`
	RedirectProfiles      map[string]RedirectProfile      `yaml:"redirect_profiles,omitempty"`
	DeferResolverProfiles map[string]DeferResolverProfile `yaml:"defer_resolver_profiles,omitempty" json:"defer_resolver_profiles,omitempty"`
	QuarantineDir         string                          `yaml:"quarantine_dir,omitempty"`
	// OnIncompleteCheck is the action when a rule's check cannot rule out a
	// match (a long argument list, or a match only across separate commands):
	// warn (default) or block. Either way the verdict names
	// incomplete_pair_check.
	OnIncompleteCheck string `yaml:"on_incomplete_check,omitempty" json:"on_incomplete_check,omitempty"`
	// BuiltInRules is set at load when the section names an action but neither
	// `enabled` nor rules. The MCP modes then supply the built-in rules under
	// that action. It is JSON-visible so the policy hash tells this apart from
	// an explicit `enabled: false` with the same action.
	BuiltInRules bool `yaml:"-" json:"built_in_rules,omitempty"`
}

// DeferConfig configures per-action held authorization for supported MCP
// transports. Unsupported synchronous transports reject action=defer.
type DeferConfig struct {
	Enabled              bool `yaml:"enabled"`
	TimeoutSeconds       int  `yaml:"timeout_seconds"`
	MaxPending           int  `yaml:"max_pending"`
	MaxPendingPerSession int  `yaml:"max_pending_per_session"`
	MaxPendingBytes      int  `yaml:"max_pending_bytes"`
	MaxCascadeDepth      int  `yaml:"max_cascade_depth"`
}

// DeferResolutionPolicy defines which affirmative signals may turn a held
// action into a terminal non-defer decision.
type DeferResolutionPolicy struct {
	ResolverProfile string        `yaml:"resolver_profile,omitempty" json:"resolver_profile,omitempty"`
	AllowOn         DeferAllowOn  `yaml:"allow_on" json:"allow_on,omitempty"`
	StepUpOn        DeferStepUpOn `yaml:"step_up_on" json:"step_up_on,omitempty"`
}

type DeferAllowOn struct {
	PolicyPermits         bool `yaml:"policy_permits" json:"policy_permits,omitempty"`
	Approval              bool `yaml:"approval" json:"approval,omitempty"`
	ToolInventoryBaseline bool `yaml:"tool_inventory_baseline" json:"tool_inventory_baseline,omitempty"`
}

type DeferStepUpOn struct {
	ApprovalRequestsHuman bool `yaml:"approval_requests_human" json:"approval_requests_human,omitempty"`
}

func (p *DeferResolutionPolicy) HasAffirmativeSignal() bool {
	if p == nil {
		return false
	}
	return p.AllowOn.Approval ||
		p.AllowOn.ToolInventoryBaseline ||
		p.StepUpOn.ApprovalRequestsHuman
}

// ToolPolicyRule defines a single tool call policy rule.
// ToolPattern matches against the tool name from params.name in tools/call requests.
// ArgPattern optionally matches against any string value in params.arguments.
// If ArgPattern is empty, the rule triggers on tool name alone.
// ArgKey optionally scopes ArgPattern to values under matching top-level argument
// keys only. Without ArgKey, ArgPattern matches against ALL argument values.
type ToolPolicyRule struct {
	Callers          []MCPDoorEnrollment    `yaml:"callers,omitempty" json:"callers,omitempty"`
	ExceptCallers    []MCPDoorEnrollment    `yaml:"except_callers,omitempty" json:"except_callers,omitempty"`
	Name             string                 `yaml:"name"`
	ToolPattern      string                 `yaml:"tool_pattern"`                 // regex matching tool name
	ArgPattern       string                 `yaml:"arg_pattern"`                  // regex matching argument values (optional)
	ArgKey           string                 `yaml:"arg_key"`                      // regex scoping arg_pattern to specific argument keys (optional)
	ArgSource        string                 `yaml:"arg_source" json:",omitempty"` // semantic argument source: empty or patch_targets
	ArgType          string                 `yaml:"arg_type"`                     // required JSON type guard for arg_key value (optional)
	ArgNumberGT      *json.Number           `yaml:"arg_number_gt"`                // match when arg_key numeric value is greater than this (optional)
	ArgNumberLT      *json.Number           `yaml:"arg_number_lt"`                // match when arg_key numeric value is less than this (optional)
	ArgLenGT         *int                   `yaml:"arg_len_gt"`                   // match when arg_key string/array length is greater than this (optional)
	ArgLenLT         *int                   `yaml:"arg_len_lt"`                   // match when arg_key string/array length is less than this (optional)
	ArgValueIn       []string               `yaml:"arg_value_in"`                 // dangerous canonical values for arg_key value (optional)
	Action           string                 `yaml:"action"`                       // per-rule override: warn, block, redirect, defer (optional)
	RedirectProfile  string                 `yaml:"redirect_profile"`             // key in redirect_profiles (required when action=redirect)
	ResolutionPolicy *DeferResolutionPolicy `yaml:"resolution_policy,omitempty" json:"resolution_policy,omitempty"`
}

const ToolPolicyArgSourcePatchTargets = "patch_targets"

// ResponseScanning configures inspection of responses, and the wording rules run on them.
type ResponseScanning struct {
	Enabled                        bool                          `yaml:"enabled"`
	Action                         string                        `yaml:"action"`              // strip, warn, block (legacy ask is deprecated and fails closed as block)
	AskTimeoutSeconds              int                           `yaml:"ask_timeout_seconds"` // deprecated no-op retained for backward-compatible config loading
	askTimeoutDefaulted            bool                          `yaml:"-" json:"-"`          // true only when ApplyDefaults synthesized the legacy 30s value
	IncludeDefaults                *bool                         `yaml:"include_defaults"`    // with the built-in wording rules on, nil/true adds the standard ones to these patterns and false doesn't
	Patterns                       []ResponseScanPattern         `yaml:"patterns"`
	ExemptDomains                  []string                      `yaml:"exempt_domains"`                                      // trusted hosts: eligible forward and TLS-intercepted responses stream unscanned; on fetch, reverse and WebSocket, wording matches only warn
	SizeExemptDomains              []string                      `yaml:"size_exempt_domains"`                                 // trusted hosts whose oversized responses get a larger bounded whole-buffer scan
	SizeExemptScanMaxBytes         int                           `yaml:"size_exempt_scan_max_bytes"`                          // per-response in-memory ceiling for over-cap size-exempt responses
	SizeExemptScanLimits           []ResponseSizeScanLimit       `yaml:"size_exempt_scan_limits,omitempty" json:",omitempty"` // expiring exact-host ceilings; all response scans still run
	SizeExemptScanMaxInflightBytes int                           `yaml:"size_exempt_scan_max_inflight_bytes"`                 // per-proxy-instance in-flight memory budget for size-exempt response scans
	UnscannablePassthrough         []UnscannablePassthroughEntry `yaml:"unscannable_passthrough"`                             // explicit audited stream-unscanned allowlist for opaque responses
	AuthenticatedArtifacts         []AuthenticatedArtifactEntry  `yaml:"authenticated_artifacts"`                             // exact signed artifacts the proxy may release after its own verification
	SSEStreaming                   GenericSSEScanning            `yaml:"sse_streaming"`                                       // generic text/event-stream inline scanning (LLM SSE)
	MCPServers                     []MCPResponseServerTrust      `yaml:"mcp_servers"`                                         // per-server MCP response trust overrides
	CoreObserveExceptions          []CoreObserveException        `yaml:"core_observe_exceptions"`                             // declared, expiring per-host observe entries for one named core response pattern
}

// CoreObserveException declares that one exact host may OBSERVE, rather than
// block on, one named immutable core response pattern.
//
// Observing never skips the scan. The pattern still runs on every
// normalization pass, the finding is still recorded, and it is still emitted
// as evidence with its own "core_observed" reason so an auditor can tell an
// operator-declared floor observation from ordinary suppression. Only the
// block is withheld, and only for the one pattern named here on the one host
// named here.
//
// This is deliberately narrower than response_scanning.exempt_domains, which
// stops scanning a host entirely. Every field below is required because a
// relaxation of the immutable floor has to name who authorized it, why, and
// when it ends.
type CoreObserveException struct {
	Host    string `yaml:"host"`    // exact host; wildcards refused
	Pattern string `yaml:"pattern"` // exact core response pattern name
	Reason  string `yaml:"reason"`  // required justification
	Owner   string `yaml:"owner"`   // required accountable owner
	Expires string `yaml:"expires"` // required future/present ISO date (YYYY-MM-DD)
}

// AuthenticatedArtifactEntry identifies one official signed rule artifact.
// It is deliberately an exact identity rather than a host or path prefix.
type AuthenticatedArtifactEntry struct {
	Host       string `yaml:"host"`
	Path       string `yaml:"path"`
	BundleName string `yaml:"bundle_name"`
}

type UnscannablePassthroughEntry struct {
	Host         string   `yaml:"host"`          // exact host or *.wildcard; must also be in size_exempt_domains
	Paths        []string `yaml:"paths"`         // required exact canonical paths
	PathPrefixes []string `yaml:"path_prefixes"` // rejected; retained only to produce an explicit migration error
	ContentTypes []string `yaml:"content_types"` // required non-textual media types; params ignored at match time
	Reason       string   `yaml:"reason"`        // required justification; control characters rejected
	Added        string   `yaml:"added"`         // optional ISO date (YYYY-MM-DD)
	Expires      string   `yaml:"expires"`       // required future/present ISO date (YYYY-MM-DD)
}

// MCPResponseTrustForServer returns the configured MCP response trust class for
// serverName. The bool is true only for an explicit per-server entry.
func (c *Config) MCPResponseTrustForServer(serverName string) (string, bool) {
	name := strings.TrimSpace(serverName)
	if c == nil || name == "" {
		return ResponseTrustUntrusted, false
	}
	for _, entry := range c.ResponseScanning.MCPServers {
		if entry.Server == name {
			return entry.Trust, true
		}
	}
	return ResponseTrustUntrusted, false
}

// MCPResponseActionForTrust maps a trust class to the fail-closed MCP
// response-scan action. Unknown values block; validation should reject them
// before runtime, but the proxy must still be conservative.
func MCPResponseActionForTrust(trust string) string {
	switch trust {
	case ResponseTrustReasoning:
		return ActionWarn
	case ResponseTrustUntrusted:
		return ActionBlock
	default:
		return ActionBlock
	}
}

// StricterAction returns whichever of a and b is stronger under the canonical
// action ordering shared with the reload-downgrade warnings, so a trust/section
// comparison can never disagree with an old/new comparison about which of two
// actions is stronger.
//
// An action this package cannot rank is not evidence about strength, so an
// unrankable side yields the other side rather than silently winning. When
// neither side ranks, a is returned: every caller passes the trust-derived
// action there, and that mapping is itself fail-closed.
func StricterAction(a, b string) string {
	aStrength, aOK := reloadActionStrength(a)
	bStrength, bOK := reloadActionStrength(b)
	switch {
	case !aOK && !bOK:
		return a
	case !aOK:
		return b
	case !bOK:
		return a
	case bStrength > aStrength:
		return b
	default:
		return a
	}
}

// MCPResponseActionForServer returns the effective MCP response-scan action for
// serverName: the trust class mapping, clamped so it can only ever be stricter
// than the enclosing response_scanning.action.
//
// Trust is allowed to tighten scanning and never to relax it. Without the clamp
// a reasoning-class server silently downgraded a configured block section to
// warn, because the trust-derived action was applied as an unconditional
// override. An untrusted server under a warn section still blocks, because that
// is trust being stricter.
//
// A nil config resolves to the untrusted class, matching per-server lookup.
func (c *Config) MCPResponseActionForServer(serverName string) string {
	trust := ResponseTrustUntrusted
	sectionAction := ""
	if c != nil {
		if configuredTrust, ok := c.MCPResponseTrustForServer(serverName); ok {
			trust = configuredTrust
		}
		sectionAction = c.ResponseScanning.Action
	}
	return StricterAction(MCPResponseActionForTrust(trust), sectionAction)
}

// GenericSSEScanning configures inline body scanning of non-A2A
// text/event-stream responses (OpenAI chat completions, Anthropic
// messages, OpenAI-compatible gateways, generic LLM SSE). When disabled the proxy
// still streams events with per-read flushing so streaming UX is never
// silently downgraded to a buffered path.
type GenericSSEScanning struct {
	Enabled       bool   `yaml:"enabled"`
	Action        string `yaml:"action"`          // warn, block (mirrors a2a_scanning.action)
	MaxEventBytes int    `yaml:"max_event_bytes"` // per-event ceiling, default 65536; also hard-bounded by the 10 MB SSE transport ceiling
}

// ResponseScanPattern is a named regex pattern for detecting prompt injection in responses.
type ResponseScanPattern struct {
	Name          string `yaml:"name"`
	Regex         string `yaml:"regex"`
	Bundle        string `yaml:"-"` // set by rules loader, not from YAML
	BundleVersion string `yaml:"-"` // set by rules loader, not from YAML
	Compiled      bool   `yaml:"-"` // true for the built-in patterns
}

// ForwardProxy configures HTTP CONNECT and absolute-URI forward proxy support.
// When enabled, the proxy accepts standard CONNECT tunnels (for HTTPS) and
// absolute-URI requests (for HTTP), applying the scanner pipeline to each target.
type ForwardProxy struct {
	Enabled                bool     `yaml:"enabled"`
	MaxTunnelSeconds       int      `yaml:"max_tunnel_seconds"`
	IdleTimeoutSeconds     int      `yaml:"idle_timeout_seconds"`
	SNIVerification        *bool    `yaml:"sni_verification"`
	SNIRequireTLS          *bool    `yaml:"sni_require_tls"`
	RedirectWebSocketHosts []string `yaml:"redirect_websocket_hosts"`
	// ConnectPorts, when non-empty, limits CONNECT tunnels to these TCP
	// ports. Empty admits any port. It restricts which ports a tunnel may
	// open; it does not make the tunnel's payload visible.
	ConnectPorts []int `yaml:"connect_ports" json:"ConnectPorts,omitempty"`
}

// TLSInterception configures CONNECT tunnel decryption for body/header scanning.
type TLSInterception struct {
	CRLURL             string   `yaml:"crl_url" json:"CRLURL,omitempty"`
	Enabled            bool     `yaml:"enabled"`
	CACertPath         string   `yaml:"ca_cert"`
	CAKeyPath          string   `yaml:"ca_key"`
	PassthroughDomains []string `yaml:"passthrough_domains"`
	CertTTL            string   `yaml:"cert_ttl"`
	CertCacheSize      int      `yaml:"cert_cache_size"`
	MaxResponseBytes   int64    `yaml:"max_response_bytes"`
}

// WebSocketProxy configures the /ws WebSocket proxy endpoint.
// When enabled, the proxy upgrades client connections, dials upstream WebSocket
// servers through the SSRF-safe dialer, and scans frames bidirectionally.
type WebSocketProxy struct {
	Enabled                  bool   `yaml:"enabled"`
	MaxMessageBytes          int    `yaml:"max_message_bytes"`
	MaxConcurrentConnections int    `yaml:"max_concurrent_connections"`
	ScanTextFrames           *bool  `yaml:"scan_text_frames"`
	AllowBinaryFrames        bool   `yaml:"allow_binary_frames"`
	ForwardCookies           bool   `yaml:"forward_cookies"`
	StripCompression         *bool  `yaml:"strip_compression"`
	MaxConnectionSeconds     int    `yaml:"max_connection_seconds"`
	IdleTimeoutSeconds       int    `yaml:"idle_timeout_seconds"`
	OriginPolicy             string `yaml:"origin_policy"` // rewrite (default), forward, strip
	// CrossMessageFieldLimit is the number of JSON fields per connection and
	// direction whose trailing text is joined with the next text message.
	// 0 selects DefaultWebSocketCrossMessageFieldLimit; the maximum is
	// MaxWebSocketCrossMessageFieldLimit. A message that cannot be joined
	// within this budget closes the connection. Omitted from the canonical
	// policy view when 0, so the default leaves policy hashes unchanged.
	CrossMessageFieldLimit int `yaml:"cross_message_field_limit" json:"CrossMessageFieldLimit,omitempty"`
	// ContentEntropyExclusions lists trusted WebSocket destination hosts whose
	// client-to-server text frames may legitimately carry opaque high-entropy
	// content. The exemption applies only to per-message content entropy; body
	// DLP, prompt-injection scanning, address protection, and CEE still run.
	// Each entry is a host string or a {host, expires, reason, owner} mapping.
	ContentEntropyExclusions []EntropyHostExclusion `yaml:"content_entropy_exclusions"`
}

// ReverseProxy configures a generic HTTP reverse proxy with body scanning.
// All requests are forwarded to the upstream URL. Request bodies are scanned
// for DLP patterns (secret exfiltration) and response bodies are scanned for
// prompt injection, using the same scanning infrastructure as the fetch and
// forward proxies.
type ReverseProxy struct {
	Enabled  bool   `yaml:"enabled"`
	Listen   string `yaml:"listen"`   // listen address (e.g. ":8888")
	Upstream string `yaml:"upstream"` // upstream URL (e.g. "http://localhost:7899")

	// Profile selects a constrained reverse-proxy behavior. Empty (default)
	// preserves the existing generic reverse proxy. "submit" tightens the
	// listener for narrow internal POST submissions: method+path allowlist,
	// per-listener trusted_upstream gate, body DLP enforced BEFORE
	// forwarding, request timeout, and full upstream URL scan. Dial-time
	// SSRF-safe transport is a follow-up hardening path, not part of this
	// profile field by itself.
	//
	// `profile:` is distinct from top-level `mode:` (strict/balanced/audit).
	// Top-level mode is enforcement posture; profile is listener shape.
	Profile string `yaml:"profile"`

	// AllowedMethods constrains which HTTP methods the listener accepts.
	// Empty in submit profile means "POST only" at request time.
	AllowedMethods []string `yaml:"allowed_methods"`

	// AllowedPaths constrains which paths the listener accepts. v1 supports
	// exact-match only. The matcher compares against the canonical decoded
	// request path; raw paths containing encoded traversal (%2e%2e/),
	// encoded slash/backslash (%2f, %5c), semicolon path params, or
	// canonicalization changes are rejected at request time.
	AllowedPaths []ReverseProxyPathRule `yaml:"allowed_paths"`

	// TrustedUpstream declares that the configured upstream host+port is
	// the only destination this listener will reach. The host+port must
	// exact-match the host+port parsed from Upstream. Required when
	// profile is "submit".
	TrustedUpstream ReverseProxyTrustedUpstream `yaml:"trusted_upstream"`

	// MaxBodyBytes caps request body size at the listener level. Effective
	// cap when used with body scanning is
	// min(MaxBodyBytes, request_body_scanning.max_body_bytes); requests
	// exceeding the cap return 413 BEFORE forwarding.
	MaxBodyBytes int64 `yaml:"max_body_bytes"`

	// MaxInflightScanBytes caps the total configured request-body scan
	// reservations held by this reverse-proxy instance. It prevents concurrent
	// uploads from multiplying buffered-body memory; a request is rejected
	// before its body is read when insufficient capacity remains.
	MaxInflightScanBytes int `yaml:"max_inflight_scan_bytes"`

	// RequestTimeoutSeconds bounds total per-request time including upstream
	// dial + body forwarding. Required positive when profile is "submit".
	RequestTimeoutSeconds int `yaml:"request_timeout_seconds"`
}

// ReverseProxyPathRule is one entry under reverse_proxy.allowed_paths.
// Only the exact form is supported in v1; the YAML decoder rejects
// unknown fields so adding a future "prefix:" or "regex:" cannot be
// silently misconfigured.
type ReverseProxyPathRule struct {
	Exact string `yaml:"exact"`
}

// ReverseProxyTrustedUpstream is a per-listener trust declaration that
// scopes the SSRF allowlist to exactly the upstream this listener is
// configured to talk to. It is intentionally narrower than the global
// SSRF allowlist: a host listed here is trusted ONLY for the port also
// listed here, and ONLY for this listener.
//
// Required fields when profile is "submit": Host, Port, Reason, Added.
// Expires is optional but recommended; if present, an expired entry
// fails the load.
type ReverseProxyTrustedUpstream struct {
	Host    string `yaml:"host"`
	Port    int    `yaml:"port"`
	Reason  string `yaml:"reason"`
	Added   string `yaml:"added"`   // RFC 3339 date (YYYY-MM-DD)
	Expires string `yaml:"expires"` // RFC 3339 date (YYYY-MM-DD), optional
}

// GitProtection configures git-aware security features.
type GitProtection struct {
	Enabled          bool     `yaml:"enabled"`
	AllowedBranches  []string `yaml:"allowed_branches"`
	BlockedCommands  []string `yaml:"blocked_commands"`
	AllowedPushRepos []string `yaml:"allowed_push_repos"`
	PrePushScan      bool     `yaml:"pre_push_scan"`
}

// FetchProxy configures the unprivileged fetch proxy.
type FetchProxy struct {
	Listen         string     `yaml:"listen"`
	TimeoutSeconds int        `yaml:"timeout_seconds"`
	MaxResponseMB  int        `yaml:"max_response_mb"`
	UserAgent      string     `yaml:"user_agent"`
	Monitoring     Monitoring `yaml:"monitoring"`
}

// Monitoring configures IPC channel anomaly detection.
type Monitoring struct {
	MaxURLLength               int          `yaml:"max_url_length"`
	EntropyThreshold           float64      `yaml:"entropy_threshold"`
	SubdomainEntropyThreshold  float64      `yaml:"subdomain_entropy_threshold"` // separate threshold for subdomain labels (default 4.0, lower than query params)
	MaxReqPerMinute            RequestLimit `yaml:"max_requests_per_minute"`     // requests per site per minute; `unlimited` turns it off
	MaxDataPerMinute           int          `yaml:"max_data_per_minute"`         // bytes per domain per minute (0 = disabled)
	Blocklist                  []string     `yaml:"blocklist"`
	SubdomainEntropyExclusions []string     `yaml:"subdomain_entropy_exclusions"` // domains excluded from subdomain entropy checks (exact or *.example.com wildcard)
	// QueryEntropyExclusions lists hosts whose URL query parameter keys and
	// values should bypass the entropy block, while subdomain and path
	// entropy gates and DLP body scanning remain enforced. Intended for
	// well-known APIs whose contract embeds high-entropy material in query
	// strings by design (e.g. S3 pre-signed download/upload URLs with
	// X-Amz-Signature / X-Amz-Credential / response-content-disposition).
	// Same wildcard rules as SubdomainEntropyExclusions: exact host or
	// "*.example.com". An empty list (default) preserves the prior
	// always-on query entropy behavior.
	QueryEntropyExclusions []string `yaml:"query_entropy_exclusions"`
	// PathEntropyExclusions scopes a path-entropy exemption to a host and
	// route, leaving subdomain entropy, query entropy, DLP and
	// SSRF enforced for the same request. Prefer this over adding a host to
	// SubdomainEntropyExclusions for a path false positive: that list governs
	// BOTH the path and subdomain gates, so it gives up a second detection.
	// Ships with five document-sharing routes (Google Docs, Sheets, Slides,
	// Forms and Drive file) and Cloudflare's challenge route, because those
	// carry opaque service-issued tokens by construction and were otherwise
	// blocked on a fresh install. A route enters the defaults on the vendor's
	// ROUTE SHAPE only, never on the identifier format. The scanner applies an
	// operator's own list IN ADDITION to the shipped set; an explicitly empty
	// list removes the shipped set.
	PathEntropyExclusions []PathEntropyExclusion `yaml:"path_entropy_exclusions"`

	// QueryEntropyParamExclusions lists exact HTTPS endpoint+parameter tuples
	// whose query value may bypass only the raw Shannon query-value entropy
	// heuristic. DLP, SSRF, path/subdomain entropy, query-key entropy, adjacent
	// parameters, rate limits, data budgets, and every other scanner still run.
	QueryEntropyParamExclusions []QueryEntropyParamExclusion `yaml:"query_entropy_param_exclusions,omitempty"`

	// ScanNestedURLs evaluates URL-shaped query parameter values as destinations
	// in their own right, running the allowlist, blocklist, and SSRF checks on the
	// nested host. It closes the relay class where an allowed host fetches an
	// attacker-named target. nil = enabled. Set false only for an endpoint whose
	// contract legitimately carries private or blocklisted URLs in query strings.
	ScanNestedURLs *bool `yaml:"scan_nested_urls"`

	// OAuthAuthorizationEndpoints explicitly grants native authorization-code GET
	// requests state/nonce entropy and HTTP loopback redirect descriptor relief.
	// Empty by default; discovery alone never installs a grant.
	OAuthAuthorizationEndpoints []OAuthAuthorizationEndpoint `yaml:"oauth_authorization_endpoints,omitempty" json:"OAuthAuthorizationEndpoints,omitempty"`

	// IssuedRedirectDelegations explicitly lets a named, expiring source route
	// issue a redirect whose exact Location receives entropy relief. Empty by
	// default; nothing else in the policy opts a source in.
	IssuedRedirectDelegations []IssuedRedirectDelegation `yaml:"issued_redirect_delegations,omitempty" json:"IssuedRedirectDelegations,omitempty"`
}

// OAuthAuthorizationEndpoint is an operator-authorized exact HTTPS endpoint.
// The grant accepts opaque client-generated state/nonce values at this endpoint;
// it does not establish that those values contain only random data.
type OAuthAuthorizationEndpoint struct {
	Host    string `yaml:"host"`
	Path    string `yaml:"path"`
	Reason  string `yaml:"reason,omitempty"`
	Owner   string `yaml:"owner,omitempty"`
	Expires string `yaml:"expires,omitempty"`
}

// QueryEntropyParamExclusion is a narrow query-value entropy exemption for one
// exact HTTPS endpoint path and one exact query parameter key.
type QueryEntropyParamExclusion struct {
	Scheme  string `yaml:"scheme,omitempty"`
	Host    string `yaml:"host"`
	Path    string `yaml:"path"`
	Param   string `yaml:"param"`
	Reason  string `yaml:"reason,omitempty"`
	Owner   string `yaml:"owner,omitempty"`
	Expires string `yaml:"expires,omitempty"`
}

// PathEntropyExclusion is a narrow URL-path entropy exemption for one host and
// one route. It affects ONLY the path-entropy gate: subdomain
// entropy, query entropy, DLP and SSRF all still run for the same request.
//
// It exists because the path gate had no STANDALONE scoped exemption. Two
// controls already reached it and neither is a plain path exemption. A
// request_policy route that names both a host and path constraints suppresses
// path entropy on exactly those paths (reqpolicy.Matcher.PathEntropyExempt),
// but only as a side effect of adopting that enforcement rail for the host,
// which an operator who just wants one route quiet has no other reason to do.
// The one standalone knob, subdomain_entropy_exclusions, is host-wide AND also
// drives the subdomain gate, so fixing a path false positive with it silently
// gave up an unrelated detection.
//
// WHAT AN ENTRY ASSERTS, and it is deliberately narrow: on this exact route the
// opaque segment is a service-issued resource identifier. It is a policy
// assertion, not a classifier, and it does NOT make the route safe. An agent
// that can place a chosen opaque segment on an exempted route, and later read
// that value back, can still use it to carry data; verify that is not possible
// for a route before exempting it.
type PathEntropyExclusion struct {
	Scheme         string `yaml:"scheme,omitempty"`                             // https when unset; http matches cleartext only
	Host           string `yaml:"host"`                                         // exact host, or *.example.com
	PathPrefix     string `yaml:"path_prefix"`                                  // literal prefix of the escaped path, e.g. /document/d/
	GoogleEditorID bool   `yaml:"google_editor_id,omitempty" json:",omitempty"` // skip one ID segment on a shipped Google route
	GraphItemID    bool   `yaml:"graph_item_id,omitempty" json:",omitempty"`    // skip one validated Graph item ID
	GraphDriveID   bool   `yaml:"graph_drive_id,omitempty" json:",omitempty"`   // skip one validated Graph drive ID
	Reason         string `yaml:"reason,omitempty"`                             // why this route is exempt, for the operator reading it later
	Owner          string `yaml:"owner,omitempty"`
	Expires        string `yaml:"expires,omitempty"`
}

// RouteScope describes the exclusion without including a request's identifier.
func (e PathEntropyExclusion) RouteScope() string {
	scheme := e.Scheme
	if scheme == "" {
		scheme = QueryEntropyParamDefaultScheme
	}
	scope := scheme + "://" + e.Host + e.PathPrefix
	if e.GoogleEditorID {
		scope += " (Google editor ID segment only)"
	}
	if e.GraphDriveID && e.GraphItemID {
		scope += " (Microsoft Graph drive and item ID segments only)"
	} else if e.GraphItemID {
		scope += " (Microsoft Graph item ID segment only)"
	} else if e.GraphDriveID {
		scope += " (Microsoft Graph drive ID segment only)"
	}
	return scope
}

// DLP configures data loss prevention scanning.
type DLP struct {
	CardBareAction     string       `yaml:"card_bare_action"` // block (default) or warn for possible card numbers: uncorroborated bare digit runs in text
	ScanEnv            bool         `yaml:"scan_env"`
	SecretsFile        string       `yaml:"secrets_file"`
	MinEnvSecretLength int          `yaml:"min_env_secret_length"` // minimum env var length for leak detection (default 16)
	IncludeDefaults    *bool        `yaml:"include_defaults"`      // nil/true: merge user patterns with defaults; false: user patterns only
	Patterns           []DLPPattern `yaml:"patterns"`
	Action             string       `yaml:"action,omitempty"` // reserved - not yet implemented; rejected at validation
	// GitHubEnterpriseHosts names exact GitHub Enterprise Server or GHE.com
	// API hosts. They extend only the compiled GitHub token audiences.
	// Public github.com API hosts stay compiled and are not listed here.
	GitHubEnterpriseHosts []string `yaml:"github_enterprise_hosts,omitempty"`
	// GitLabHosts names exact self-managed or Dedicated GitLab hosts. They
	// extend only the compiled GitLab token audiences. gitlab.com stays compiled.
	GitLabHosts []string `yaml:"gitlab_hosts,omitempty"`
}

// DLPPattern is a named regex pattern for detecting secrets in URLs, request
// bodies and headers, and other scanned outbound text.
type DLPPattern struct {
	Keywords                            []string `yaml:"keywords,omitempty" json:"Keywords,omitempty"`
	KeywordWindow                       *int     `yaml:"keyword_window,omitempty" json:"KeywordWindow,omitempty"`
	Name                                string   `yaml:"name"`
	Regex                               string   `yaml:"regex"`
	Severity                            string   `yaml:"severity"`            // critical, high, medium, low
	Validator                           string   `yaml:"validator,omitempty"` // post-match checksum; see Validator* constants
	ExemptDomains                       []string `yaml:"exempt_domains"`      // domains where this pattern is not enforced
	Action                              string   `yaml:"action,omitempty"`    // "" or "warn"; warn is refused for built-in patterns
	Bundle                              string   `yaml:"-"`                   // set by rules loader, not from YAML
	BundleVersion                       string   `yaml:"-"`                   // set by rules loader, not from YAML
	Compiled                            bool     `yaml:"-"`                   // true for patterns created in Defaults()
	CredentialAudienceHosts             []string `yaml:"-"`                   // compiled built-ins only; strict YAML rejects attempts to configure it
	CredentialAudienceAuthorizationOnly bool     `yaml:"-"`                   // compiled built-ins only; restricts audience allowance to Authorization headers
	CredentialAudienceCarrierMask       uint32   `yaml:"-"`                   // compiled built-ins only; which surfaces may carry the credential
	CredentialAudienceGitHosts          []string `yaml:"-"`                   // compiled built-ins only; hosts of the git-over-HTTPS Basic rule
	CredentialAudienceRegistryHosts     []string `yaml:"-"`                   // compiled built-ins only; hosts of the package-registry Basic or bearer rule
	// CredentialURLWhitespaceGrammar is set only by the built-in default
	// registry. It is runtime provenance, not an operator-facing setting.
	CredentialURLWhitespaceGrammar bool `yaml:"-"`
	// BuiltInCreditCard is set only by the built-in default registry and
	// restored by the loader for exact unmodified copies when defaults are
	// included (so shipped YAML presets retain it while explicit
	// include_defaults: false configs and operator-constructed rules do not).
	// It is runtime provenance, not an operator-facing setting.
	BuiltInCreditCard bool `yaml:"-" json:"-"`
}

// AddressProtection configures crypto address poisoning detection.
// This is destination verification, not secret detection - separate from DLP.
// Detects lookalike blockchain addresses compared against a user-supplied
// allowlist of known-good destinations.
type AddressProtection struct {
	Enabled          bool             `yaml:"enabled"`
	Action           string           `yaml:"action"`            // block or warn (for poisoning/lookalike findings)
	UnknownAction    string           `yaml:"unknown_action"`    // allow, warn, or block (for valid addresses not in allowlist)
	AllowedAddresses []string         `yaml:"allowed_addresses"` // global baseline allowlist (free tier)
	Chains           AddressChains    `yaml:"chains"`
	Similarity       SimilarityConfig `yaml:"similarity"`
}

// AddressChains toggles which blockchain address formats to detect.
// nil = use chain-specific default (ETH/BTC/BNB: true, SOL: false).
type AddressChains struct {
	ETH *bool `yaml:"eth"` // nil = true when feature enabled
	BTC *bool `yaml:"btc"` // nil = true when feature enabled
	SOL *bool `yaml:"sol"` // nil = false (disabled by default, high FP risk from base58 regex)
	BNB *bool `yaml:"bnb"` // nil = true when feature enabled
}

// SimilarityConfig controls the prefix/suffix comparison for address poisoning detection.
// Compared on chain-specific CompareKey (payload), not the full address string.
type SimilarityConfig struct {
	PrefixLength int `yaml:"prefix_length"` // default 4
	SuffixLength int `yaml:"suffix_length"` // default 4
}

// SeedPhraseDetection configures BIP-39 mnemonic seed phrase detection.
// Action is not configurable here - it follows the transport-level DLP action
// (URL scan: block, MCP/body/header: transport config).
type SeedPhraseDetection struct {
	Enabled        *bool `yaml:"enabled"`         // nil = true (security default)
	MinWords       int   `yaml:"min_words"`       // minimum consecutive BIP-39 words (default 12)
	VerifyChecksum *bool `yaml:"verify_checksum"` // nil = true (validate BIP-39 checksum)
}

// SSRF configures SSRF protection options beyond the default internal CIDRs.
type SSRF struct {
	// IPAllowlist exempts specific IP ranges from SSRF blocking. CIDRs listed
	// here are still considered "internal" but are explicitly trusted by the
	// operator. Complementary to trusted_domains: this is IP-based trust,
	// trusted_domains is hostname-based trust.
	IPAllowlist []string `yaml:"ip_allowlist"`
}

// DNS configures hostname resolution overrides applied to the SSRF DNS
// check and the proxy's dial path. Each entry maps a hostname to one or
// more static IPs; matching lookups bypass the system resolver and return
// the configured IPs directly. Designed for reproducible test harnesses
// (e.g. agent-egress-bench fixtures published on loopback): combined with
// trusted_domains, an operator can let pipelock reach an internal fixture
// at a stable hostname while raw-IP SSRF attacks targeting the same range
// remain blocked, because the IP-literal path never consults this map.
// HostOverrides is empty by default; configuring it does not weaken any
// security check on its own - exemption still requires a trusted_domains
// entry for the same hostname.
type DNS struct {
	HostOverrides map[string][]string `yaml:"host_overrides"`
}

// LoggingConfig configures audit logging.
type LoggingConfig struct {
	Format         string `yaml:"format"` // json, text
	Output         string `yaml:"output"` // stdout, file, both
	File           string `yaml:"file"`
	IncludeAllowed bool   `yaml:"include_allowed"`
	IncludeBlocked bool   `yaml:"include_blocked"`
	// RedactSecrets is reserved for future use (v0.2.0).
	// Currently parsed from config but not enforced.
}

// RecordsBlockedToFile reports whether refusals are appended to a file that
// `pipelock explain event` can read later.
func (l LoggingConfig) RecordsBlockedToFile() bool {
	return l.IncludeBlocked && l.File != "" && (l.Output == OutputFile || l.Output == OutputBoth)
}

// SessionProfiling configures per-session behavioral analysis.
// Tracks domains and scanner signals per agent session to detect anomalous
// behavior patterns like sudden domain bursts.
type SessionProfiling struct {
	Enabled                bool   `yaml:"enabled"`
	AnomalyAction          string `yaml:"anomaly_action"`           // warn, block
	DomainBurst            int    `yaml:"domain_burst"`             // new domains in one window to flag
	WindowMinutes          int    `yaml:"window_minutes"`           // rolling window duration
	MaxSessions            int    `yaml:"max_sessions"`             // hard cap on concurrent sessions
	SessionTTLMinutes      int    `yaml:"session_ttl_minutes"`      // idle eviction TTL
	CleanupIntervalSeconds int    `yaml:"cleanup_interval_seconds"` // background cleanup period
}

// AdaptiveEnforcement configures per-session threat scoring with escalation.
// Enforced findings accumulate score; warnings are observations without points.
// Crossing a threshold applies the configured per-level enforcement upgrades.
type AdaptiveEnforcement struct {
	Enabled                   bool             `yaml:"enabled"`
	EscalationThreshold       float64          `yaml:"escalation_threshold"`         // points before escalation
	DecayPerCleanRequest      float64          `yaml:"decay_per_clean_request"`      // score reduction per clean request
	LevelDurationSeconds      int              `yaml:"level_duration_seconds"`       // seconds before time-based level de-escalation
	DeescalationCheckSeconds  int              `yaml:"deescalation_check_seconds"`   // background sweep interval for time-based de-escalation
	CleanRequestsToDeescalate int              `yaml:"clean_requests_to_deescalate"` // consecutive clean requests before one level drop; 0 disables
	SeverityWeightedSignals   bool             `yaml:"severity_weighted_signals"`    // opt-in lower scoring for low/noisy block signals
	CooperativeToolDownweight bool             `yaml:"cooperative_tool_downweight"`  // downweight burst anomalies from known cooperative tool UAs
	Levels                    EscalationLevels `yaml:"levels"`
	ExemptDomains             []string         `yaml:"exempt_domains"` // DLP findings on these hosts skip escalation scoring and action upgrades
}

// EscalationLevels configures per-level enforcement behavior.
// Pointer fields distinguish "omitted (apply defaults)" from "explicitly softened".
type EscalationLevels struct {
	Elevated EscalationActions `yaml:"elevated"`
	High     EscalationActions `yaml:"high"`
	Critical EscalationActions `yaml:"critical"`
}

// EscalationActions defines enforcement upgrades for a single escalation level.
type EscalationActions struct {
	UpgradeWarn *string `yaml:"upgrade_warn"` // nil=default, "block"=upgrade, ""=no upgrade
	UpgradeAsk  *string `yaml:"upgrade_ask"`  // nil=default, "block"=upgrade, ""=no upgrade
	BlockAll    *bool   `yaml:"block_all"`    // nil=default, true=session deny, false=no
}

// MCPSessionBinding configures tool inventory validation per MCP connection.
// Captures tool names on first tools/list response and validates subsequent
// tools/call requests against that baseline.
type MCPSessionBinding struct {
	Enabled           bool   `yaml:"enabled"`
	UnknownToolAction string `yaml:"unknown_tool_action"` // warn, block
	NoBaselineAction  string `yaml:"no_baseline_action"`  // warn, block
	// ListenerRequireStateToken, when true, refuses HTTP reverse-listener
	// requests that have neither an authenticated principal nor a
	// Pipelock-issued session token. Omitted, YAML null, and explicit false
	// keep the v3.3 compatibility path: unauthenticated clients are
	// partitioned by the legacy session header. The omitted default is false
	// because requiring a token is a breaking change for existing MCP HTTP
	// deployments whose clients do not perform the Pipelock handshake.
	ListenerRequireStateToken *bool `yaml:"listener_require_state_token" json:"listener_require_state_token,omitempty"`
}

// RequiresListenerStateToken reports the effective HTTP-listener token
// requirement. Omitted and YAML-null values are false.
func (s MCPSessionBinding) RequiresListenerStateToken() bool {
	return s.ListenerRequireStateToken != nil && *s.ListenerRequireStateToken
}

// A2AScanning configures scanning of Google A2A (Agent-to-Agent) protocol
// traffic. Detects A2A messages in forward proxy and MCP HTTP proxy paths,
// applies field-aware scanning with URL/text/secret classification.
type A2AScanning struct {
	Enabled                   bool   `yaml:"enabled"`
	Action                    string `yaml:"action"`                      // block, warn
	ScanAgentCards            bool   `yaml:"scan_agent_cards"`            // Agent Card skill poisoning
	DetectCardDrift           bool   `yaml:"detect_card_drift"`           // rug-pull detection on Agent Cards
	SessionSmugglingDetection bool   `yaml:"session_smuggling_detection"` // reserved, not enforced: no transport tracks contextId
	MaxContextMessages        int    `yaml:"max_context_messages"`        // reserved, not enforced (default 100)
	MaxContexts               int    `yaml:"max_contexts"`                // reserved, not enforced (default 1000)
	ScanRawParts              bool   `yaml:"scan_raw_parts"`              // decode text-like Part.raw
	MaxRawSize                int    `yaml:"max_raw_size"`                // encoded size cap for Part.raw decode (default 1MB)

	// RequireSignedAgentCards, when true, treats an UNSIGNED Agent Card as a
	// finding (enforced at Action). Default false: unsigned cards keep their
	// existing scan/drift behavior. A card that carries a signature is always
	// verified when TrustedAgentCardKeys is non-empty, regardless of this flag.
	RequireSignedAgentCards bool `yaml:"require_signed_agent_cards"`

	// TrustedAgentCardKeys lists the Ed25519 public keys pipelock will accept as
	// authoritative signers of Agent Cards, each scoped to one or more origins.
	// When non-empty, Agent Cards carrying a JWS signature are cryptographically
	// verified against these keys; a card whose signature does not verify against
	// a trusted key scoped to the card's origin fails closed at Action.
	TrustedAgentCardKeys []A2ATrustedCardKey `yaml:"trusted_agent_card_keys"`
}

// A2ATrustedCardKey is one operator-pinned Agent Card signing key. A pinned key
// authorizes a specific signer for specific card origins; it is not globally
// trusted to sign any Agent Card. The JWS "kid" header is treated as a lookup
// hint only — never as authority — so a card cannot select which key verifies it.
type A2ATrustedCardKey struct {
	// KeyID is the operator's label for this key. It is matched against the JWS
	// "kid" header as a lookup hint. Must be non-empty and unique.
	KeyID string `yaml:"key_id"`
	// PublicKey is the Ed25519 public key, either pipelock-encoded
	// (pipelock-ed25519-public-v1) or raw hex.
	PublicKey string `yaml:"public_key"`
	// AllowedOrigins scopes this key to specific card origins (scheme://host[:port]).
	// A signature by this key is only accepted on a card fetched from a listed
	// origin. Must be non-empty.
	AllowedOrigins []string `yaml:"allowed_origins"`
}

// RequestBodyScanning configures DLP scanning of request bodies and headers
// on the forward proxy path. Catches secrets exfiltrated via POST bodies or
// smuggled in Authorization/Cookie headers. CONNECT tunnels are out of scope
// (TLS-encrypted, can't scan without MITM).
type RequestBodyScanning struct {
	Enabled                   bool                              `yaml:"enabled"`
	Action                    string                            `yaml:"action"`                                                                     // warn, block (no strip for bodies)
	PatternActions            map[string]string                 `yaml:"pattern_actions"`                                                            // per-DLP-pattern action override: warn or block; cannot downgrade core DLP
	DisablePatterns           []string                          `yaml:"disable_patterns"`                                                           // non-core DLP pattern names skipped by request body/header scanning
	MaxBodyBytes              int                               `yaml:"max_body_bytes"`                                                             // fail-closed above this limit
	ScanHeaders               bool                              `yaml:"scan_headers"`                                                               // scan request headers for DLP
	IssuerBoundSessionCookies bool                              `yaml:"issuer_bound_session_cookies" json:"issuer_bound_session_cookies,omitempty"` // default true; skip cookie pairs returned to their intercepted HTTPS issuer
	HeaderMode                string                            `yaml:"header_mode"`                                                                // full DLP selection: "sensitive" or "all"; forwarded values retain core DLP
	SensitiveHeaders          []string                          `yaml:"sensitive_headers"`                                                          // headers receiving full DLP in sensitive mode
	IgnoreHeaders             []string                          `yaml:"ignore_headers"`                                                             // headers skipping non-core DLP in all mode; forwarded values retain core DLP
	ContentEntropyEnabled     bool                              `yaml:"content_entropy_enabled"`                                                    // per-message opaque high-entropy body/frame detection
	ContentEntropyAction      string                            `yaml:"content_entropy_action"`                                                     // warn, block
	ContentEntropyThreshold   float64                           `yaml:"content_entropy_threshold"`                                                  // Shannon entropy bits per character (0,8]; non-positive fails validation while enabled
	ContentEntropyMinLength   int                               `yaml:"content_entropy_min_length"`
	ContentEntropyExclusions  []EntropyHostExclusion            `yaml:"content_entropy_exclusions"`  // host patterns (string, or mapping with expires) exempt from per-message content entropy only
	ContentEntropyWarnRoutes  []RequestBodyEntropyWarnRoute     `yaml:"content_entropy_warn_routes"` // exact-path or path-prefix HTTPS routes where entropy findings warn; all other scanners remain enforced
	SigV4CredentialRoutes     []RequestBodySigV4CredentialRoute `yaml:"sigv4_credential_routes"`     // exact HTTPS body routes allowed to carry structurally valid presigned URLs
	TrustedHosts              []string                          `yaml:"trusted_hosts"`               // destinations where fully redacted critical DLP follows the configured action instead of hard blocking; scanning still runs and wording follows request_body_scanning.action on every destination
}

// RequestBodyEntropyWarnRoute is a narrow, expiring operator exception for
// legitimate opaque uploads. It changes only request-body entropy findings
// from block to warn on one HTTPS destination. Content-Type is an
// operator-intent constraint, not proof that attacker-controlled bytes are safe.
//
// A route names exactly one of Path (one exact canonical path, non-textual
// content types only) or PathPrefix (a path-segment prefix, for service-issued
// routes with a per-request segment; textual content types are allowed because
// the payloads such routes exist for are textual). Either way only entropy
// findings downgrade: DLP and every other scanner stay enforced.
type RequestBodyEntropyWarnRoute struct {
	Host         string   `yaml:"host"`
	Path         string   `yaml:"path,omitempty"`
	PathPrefix   string   `yaml:"path_prefix,omitempty" json:"path_prefix,omitempty"`
	ContentTypes []string `yaml:"content_types"`
	Methods      []string `yaml:"methods,omitempty"`
	Reason       string   `yaml:"reason"`
	Owner        string   `yaml:"owner"`
	Expires      string   `yaml:"expires"`
}

// RequestBodySigV4CredentialRoute authorizes one exact HTTPS request-body
// route to carry a structurally valid SigV4 presigned URL. It never exempts a
// bare credential or a malformed URL, and it does not affect headers or other
// text-DLP surfaces.
type RequestBodySigV4CredentialRoute struct {
	Host         string   `yaml:"host"`
	Path         string   `yaml:"path"`
	ContentTypes []string `yaml:"content_types"`
	Methods      []string `yaml:"methods"`
	Reason       string   `yaml:"reason"`
	Owner        string   `yaml:"owner"`
	Expires      string   `yaml:"expires"`
}

// CrossRequestDetection configures cross-request exfiltration detection.
// Tracks cumulative entropy and reassembles outbound fragments per session
// to catch secrets split across multiple requests.
type CrossRequestDetection struct {
	Enabled            bool                      `yaml:"enabled"`
	Action             string                    `yaml:"action"` // block, warn (applies to fragment DLP match)
	EntropyBudget      CrossRequestEntropyBudget `yaml:"entropy_budget"`
	FragmentReassembly CrossRequestFragments     `yaml:"fragment_reassembly"`
}

// CrossRequestEntropyBudget configures per-session entropy tracking.
type CrossRequestEntropyBudget struct {
	Enabled       bool     `yaml:"enabled"`
	BitsPerWindow float64  `yaml:"bits_per_window"` // total Shannon entropy bits before signaling
	WindowMinutes int      `yaml:"window_minutes"`  // sliding window duration
	Action        string   `yaml:"action"`          // warn, block (entropy alone is medium-confidence)
	ExemptDomains []string `yaml:"exempt_domains"`  // domains excluded from entropy budget (e.g. API polling endpoints with tokens in URLs)
}

// CrossRequestFragments configures outbound payload fragment reassembly.
type CrossRequestFragments struct {
	Enabled        bool `yaml:"enabled"`
	MaxBufferBytes int  `yaml:"max_buffer_bytes"` // per-session rolling buffer cap
	// MaxSessions bounds how many sessions may hold fragment evidence. A
	// POINTER so an omitted value (nil, take the default) is distinguishable
	// from an explicit one. Normalization used to coerce any non-positive value
	// to the default, which silently accepted an operator's `max_sessions: 0`
	// and made the validation rule unreachable through Load.
	MaxSessions   *int `yaml:"max_sessions"`
	WindowMinutes int  `yaml:"window_minutes"` // fragment retention window (independent of entropy budget)
}

const DefaultCrossRequestFragmentMaxSessions = 10000

// ResolvedMaxSessions returns the session ledger bound this configuration
// actually runs with. Both transports build their own fragment buffer, and each
// carried its own copy of this defaulting rule, so the two could drift while
// nothing failed. Validation rejects an explicit non-positive value, so a
// non-nil pointer here is always usable.
func (f CrossRequestFragments) ResolvedMaxSessions() int {
	if f.MaxSessions != nil && *f.MaxSessions > 0 {
		return *f.MaxSessions
	}
	return DefaultCrossRequestFragmentMaxSessions
}

// KillSwitch configures the emergency deny-all kill switch.
// When active, all requests are rejected except the exemptions below, which
// only the HTTP front door honors: health_exempt, metrics_exempt and
// api_exempt cover Pipelock's own /health and /metrics paths and its
// kill-switch and session admin routes under /api/v1 (on the main port only
// when the API has no separate port) on a request made to Pipelock itself
// (never on proxied traffic), and
// allowlist_ips covers HTTP, forward-proxy and intercepted CONNECT requests by
// client IP (not during uncertain Conductor apply). MCP transports, the raw
// reverse proxy and established relay connections ignore every exemption.
// Seven activation sources (config, API, Conductor remote
// kill, Conductor stale bundle, uncertain Conductor apply, SIGUSR1, sentinel
// file) are OR-composed: any one active means the kill switch is engaged.
type KillSwitch struct {
	Enabled       bool     `yaml:"enabled"`
	SentinelFile  string   `yaml:"sentinel_file"`
	Message       string   `yaml:"message"`
	HealthExempt  *bool    `yaml:"health_exempt"`
	MetricsExempt *bool    `yaml:"metrics_exempt"`
	APIExempt     *bool    `yaml:"api_exempt"` // exempt kill-switch and session admin routes under /api/v1 (default true)
	APIToken      string   `yaml:"api_token"`
	APITokenFile  string   `yaml:"api_token_file" json:",omitempty"`
	APIListen     string   `yaml:"api_listen"` // separate listen address for kill switch API (e.g. "0.0.0.0:9090")
	AllowlistIPs  []string `yaml:"allowlist_ips"`
}

// HealthWatchdog configures the wedge-detection watchdog.
//
// The watchdog tracks scanner and self heartbeats plus proxy-supplied
// structural checks for config, session, and killswitch wiring. The /health
// endpoint reports a nested subsystems map and returns 503 Service Unavailable
// when any subsystem is unhealthy. Detection is hybrid for the scanner:
// passive heartbeats are the normal-path signal, and a bounded synthetic
// scanner probe runs only when the scanner heartbeat is stale.
//
// Settings are immutable across hot reload for v1 - changes require a process
// restart. Reload logs a warning if values differ from startup. Enabled
// defaults to true (fail-open for the watchdog: detection on by default so an
// operator who omits the section still gets wedge protection).
type HealthWatchdog struct {
	Enabled         bool `yaml:"enabled"`
	IntervalSeconds int  `yaml:"interval_seconds"` // tick rate; staleness threshold is 3 × this. Defaults to 2.
	// ExposeSubsystems controls whether /health includes the per-subsystem
	// boolean breakdown (scanner / config / session / killswitch / watchdog)
	// alongside the overall status. The breakdown is operationally useful
	// for diagnosing wedges but lets unauthenticated callers distinguish
	// scanner failure from config failure from killswitch wiring, which is
	// material reconnaissance against a security boundary product. Defaults
	// to false: /health still returns 503 when any subsystem is unhealthy
	// so external supervisors keep a clean liveness signal, but the response
	// body omits the subsystem map. Operators who want the breakdown on a
	// trusted network set this to true; a future change can move the detail
	// to the authenticated kill-switch API listener.
	ExposeSubsystems bool `yaml:"expose_subsystems"`
}

// IntervalDuration returns the watchdog tick interval. Defaults to 2s when
// IntervalSeconds is zero or negative.
func (h HealthWatchdog) IntervalDuration() time.Duration {
	if h.IntervalSeconds <= 0 {
		return 2 * time.Second
	}
	return time.Duration(h.IntervalSeconds) * time.Second
}

// EmitConfig configures external event emission (webhook, syslog, and OTLP).
type EmitConfig struct {
	InstanceID string          `yaml:"instance_id"` // defaults to hostname
	Filter     EmitFilter      `yaml:"filter" json:"-"`
	Webhook    WebhookConfig   `yaml:"webhook"`
	Syslog     SyslogConfig    `yaml:"syslog"`
	OTLP       OTLPConfig      `yaml:"otlp"`
	Forwarder  ForwarderConfig `yaml:"forwarder" json:"-"`

	// CorrelationHeader names one client request header whose value is
	// copied into emitted events as correlation_id for the request it came
	// from. Empty disables it. The value is attacker-influenced, so it is
	// length-capped, charset-checked and DLP-scanned before use, and omitted
	// on any failure. It never enters signed receipts or other evidence
	// formats. json:"-" because it is a telemetry-output knob with no effect
	// on detection or enforcement, like Filter above.
	CorrelationHeader string `yaml:"correlation_header" json:"-"`
}

// ForwarderConfig configures the Enterprise durable SIEM HTTP forwarder.
// An empty URL disables it. DestinationAllowlist accepts exact hosts only.
type ForwarderConfig struct {
	URL                  string   `yaml:"url"`
	DestinationAllowlist []string `yaml:"destination_allowlist"`
	SpoolFile            string   `yaml:"spool_file"`
	CursorFile           string   `yaml:"cursor_file"`
	AuthToken            string   `yaml:"auth_token" json:"-"`
	MinSeverity          string   `yaml:"min_severity"`
	TimeoutSeconds       int      `yaml:"timeout_seconds"`
	QueueSize            int      `yaml:"queue_size"`

	// MaxSpoolBytes caps the on-disk spool. Once an append would exceed it
	// while the endpoint is unreachable, new events are dropped (counted, not
	// retried forever) so a stalled forwarder cannot exhaust host disk.
	// Defaults to 100 MiB when zero or negative.
	MaxSpoolBytes int64 `yaml:"max_spool_bytes"`

	// AllowInsecureHTTP permits a plaintext http:// destination to a
	// non-loopback host. Off by default: cleartext forwarding exposes audit
	// payloads on the wire, and an auth_token over plaintext is refused
	// regardless of this flag. Numeric loopback destinations are exempt;
	// named localhost is resolution-checked and dial-pinned by the runtime.
	AllowInsecureHTTP bool `yaml:"allow_insecure_http" json:"-"`
}

// defaultForwarderMaxSpoolBytes bounds the SIEM forwarder spool at 100 MiB when
// the operator does not set max_spool_bytes.
const defaultForwarderMaxSpoolBytes int64 = 100 << 20

// EmitFilter configures additive export filtering across all emit sinks.
type EmitFilter struct {
	Actions       []string `yaml:"actions"`
	DecisionTypes []string `yaml:"decision_types"`
	Agents        []string `yaml:"agents"`
}

// OTLPConfig configures the OpenTelemetry log export sink (HTTP/protobuf).
type OTLPConfig struct {
	Endpoint       string            `yaml:"endpoint"`        // base URL, /v1/logs appended
	Headers        map[string]string `yaml:"headers"`         // custom headers (auth, tenant)
	TimeoutSeconds int               `yaml:"timeout_seconds"` // per-request timeout (default 10)
	MinSeverity    string            `yaml:"min_severity"`    // info, warn, critical
	QueueSize      int               `yaml:"queue_size"`      // async buffer size (default 256)
	Gzip           bool              `yaml:"gzip"`            // compress requests

	// AgentThreatDetectionEmit adds attributes proposed by the unstable
	// OTel `agent.threat.detection.*` semantic convention to scanner-decision
	// log records. Off by default; opt in by setting true. Attribute names
	// may change in subsequent Pipelock releases until the convention is
	// accepted by the OTel SIG. See docs/observability/agent-threat-detection.md.
	//
	// json:"-" because this is a telemetry-output knob with no effect on
	// detection or enforcement semantics, and policySemanticView's
	// canonical hash must remain stable across pure-telemetry field
	// additions. Verifiers compare detection semantics, not emission
	// destinations.
	AgentThreatDetectionEmit bool `yaml:"agent_threat_detection_emit" json:"-"`
}

// WebhookConfig configures the webhook emission sink.
type WebhookConfig struct {
	URL         string `yaml:"url"`
	MinSeverity string `yaml:"min_severity"` // info, warn, critical
	AuthToken   string `yaml:"auth_token"`
	TimeoutSecs int    `yaml:"timeout_seconds"`
	QueueSize   int    `yaml:"queue_size"`
	Format      string `yaml:"format" json:"-"` // json (default), cef, or ocsf
}

// SyslogConfig configures the syslog emission sink (RFC 5424).
type SyslogConfig struct {
	Address     string `yaml:"address"`         // e.g. "udp://syslog.example.com:514"
	MinSeverity string `yaml:"min_severity"`    // info, warn, critical
	Facility    string `yaml:"facility"`        // e.g. "local0" (default)
	Tag         string `yaml:"tag"`             // e.g. "pipelock" (default)
	Format      string `yaml:"format" json:"-"` // json (default), cef, or ocsf
}

// MCPWSListener holds reserved settings for an inbound MCP WebSocket listener.
// The current CLI has no such listener: mcp proxy rejects --listen with a ws://
// or wss:// upstream, which runs only in stdio mode. The fields are validated
// and defaulted at load but no runtime path reads them.
type MCPWSListener struct {
	AllowedOrigins []string `yaml:"allowed_origins"` // additional browser origins to allow (loopback always allowed)
	MaxConnections int      `yaml:"max_connections"` // max concurrent inbound WS connections (default 100)
}

// SentryConfig configures opt-in Sentry error reporting with event minimization.
// Crash reporting is enabled only when enabled is explicitly true and a DSN is
// configured here or through SENTRY_DSN.
type SentryConfig struct {
	Enabled     *bool    `yaml:"enabled"`     // nil = false (default disabled)
	DSN         string   `yaml:"dsn"`         // Sentry DSN; also reads SENTRY_DSN env
	Environment string   `yaml:"environment"` // e.g. "production" (default)
	SampleRate  *float64 `yaml:"sample_rate"` // nil = 1.0; >0.0-1.0 when enabled
	Debug       bool     `yaml:"debug"`       // SDK debug mode
}

// ToolChainDetection configures MCP tool call chain pattern detection.
// Detects attack patterns in sequences of tool calls using subsequence
// matching with a configurable max_gap constraint.
type ToolChainDetection struct {
	Enabled          bool                `yaml:"enabled"`
	Action           string              `yaml:"action"`            // warn, block
	WindowSize       int                 `yaml:"window_size"`       // max tool calls in history
	WindowSeconds    int                 `yaml:"window_seconds"`    // time-based eviction
	MaxGap           *int                `yaml:"max_gap"`           // max innocent calls between steps (nil = default 3)
	ToolCategories   map[string][]string `yaml:"tool_categories"`   // category -> tool name patterns
	PatternOverrides map[string]string   `yaml:"pattern_overrides"` // pattern name -> action override
	CustomPatterns   []ChainPattern      `yaml:"custom_patterns"`

	// SensitivityLabels overrides keyword-based sensitivity classification.
	// Keys are label names ("untrusted_source", "sensitive_source",
	// "external_sink"); values are exact tool name patterns or globs.
	// When set, overrides win over keyword fallback. Empty map = keyword-only.
	//
	// Lethal-trifecta detection (untrusted_source -> sensitive_source ->
	// external_sink in sequence within the chain window) emits a critical
	// verdict named "lethal-trifecta". Change its action by adding
	// "lethal-trifecta" to PatternOverrides.
	SensitivityLabels map[string][]string `yaml:"sensitivity_labels"`
}

// ChainPattern defines a tool call chain to detect.
type ChainPattern struct {
	Name     string   `yaml:"name"`
	Sequence []string `yaml:"sequence"` // category names
	Severity string   `yaml:"severity"` // medium, high, critical
	Action   string   `yaml:"action"`   // optional per-pattern override
}

// AgentProfile defines per-agent policy overrides. Fields that are set
// override the base config; fields left at zero value inherit from base.
type AgentProfile struct {
	Listeners        []string              `yaml:"listeners,omitempty"`
	SourceCIDRs      []string              `yaml:"source_cidrs,omitempty"`
	Mode             string                `yaml:"mode,omitempty"`
	Enforce          *bool                 `yaml:"enforce,omitempty"`
	APIAllowlist     []string              `yaml:"api_allowlist,omitempty"`
	DLP              *AgentDLP             `yaml:"dlp,omitempty"`
	RateLimit        *AgentRateLimit       `yaml:"rate_limit,omitempty"`
	SessionProfiling *AgentSessionProf     `yaml:"session_profiling,omitempty"`
	MCPToolPolicy    *MCPToolPolicy        `yaml:"mcp_tool_policy,omitempty"`
	Budget           BudgetConfig          `yaml:"budget,omitempty"`
	AllowedAddresses []string              `yaml:"allowed_addresses,omitempty"` // per-agent crypto address allowlist (Pro, gated by FeatureAgents; additive with global)
	Sandbox          *AgentSandboxOverride `yaml:"sandbox,omitempty"`           // per-agent sandbox overrides (Pro, gated by FeatureAgents)
	TrustedDomains   []string              `yaml:"trusted_domains,omitempty"`   // per-agent SSRF-exempt domains (replace, not merge)
}

// AgentDLP controls DLP pattern merging for agent profiles.
type AgentDLP struct {
	IncludeDefaults *bool        `yaml:"include_defaults,omitempty"` // nil/true: append to base; false: replace
	Patterns        []DLPPattern `yaml:"patterns,omitempty"`
}

// AgentRateLimit overrides rate limit settings per agent.
type AgentRateLimit struct {
	MaxRequestsPerMinute int `yaml:"max_requests_per_minute,omitempty"`
	MaxDataPerMinute     int `yaml:"max_data_per_minute,omitempty"`
}

// AgentSessionProf overrides per-agent session profiling thresholds.
// Global-only fields (max_sessions, session_ttl_minutes, cleanup_interval_seconds)
// are NOT included; validation rejects them in agent profiles.
type AgentSessionProf struct {
	DomainBurst   int    `yaml:"domain_burst,omitempty"`
	AnomalyAction string `yaml:"anomaly_action,omitempty"`
}

const (
	ReceiptFormatLegacy = "legacy"
	ReceiptFormatV3     = "v3"
)

// BudgetConfig defines per-agent request budgets. Zero values mean unlimited.
type BudgetConfig struct {
	MaxRequestsPerSession      int                `yaml:"max_requests_per_session,omitempty"`
	MaxBytesPerSession         int                `yaml:"max_bytes_per_session,omitempty"`
	MaxUniqueDomainsPerSession int                `yaml:"max_unique_domains_per_session,omitempty"`
	WindowMinutes              int                `yaml:"window_minutes,omitempty"`
	MaxToolCallsPerSession     int                `yaml:"max_tool_calls_per_session,omitempty"`
	MaxConcurrentToolCalls     int                `yaml:"max_concurrent_tool_calls,omitempty"` // reserved; validation rejects nonzero values
	MaxWallClockMinutes        int                `yaml:"max_wall_clock_minutes,omitempty"`
	MaxRetriesPerTool          int                `yaml:"max_retries_per_tool,omitempty"`  // same tool+args; zero disables retry limiting
	LoopDetectionWindow        int                `yaml:"loop_detection_window,omitempty"` // tool calls to track for pattern detection; zero disables
	CostMultipliers            map[string]float64 `yaml:"cost_multipliers,omitempty"`      // optional domain -> cost weight
	DoWAction                  string             `yaml:"dow_action,omitempty"`            // "block" or "warn" (default "block")
	// DoWMinSubjectTrust is the weakest subject identification this budget will
	// be billed against: "network" (peer address), "agent" (bound or configured
	// agent identity), or "principal" (authenticated identity). A request
	// identified below the minimum is refused. Empty means "network", because
	// enabling a budget must not by itself start refusing traffic Pipelock can
	// already account for. Raise it where clients share a NAT or ingress and
	// per-address accounting would let them spend each other's allowance.
	DoWMinSubjectTrust string `yaml:"dow_min_subject_trust,omitempty"`
}

// FlightRecorder configures the tamper-evident evidence recording system.
type FlightRecorder struct {
	ReceiptFormat               string                       `yaml:"receipt_format,omitempty" json:"-"` // restart-only
	Enabled                     bool                         `yaml:"enabled"`
	Dir                         string                       `yaml:"dir"`
	ReceiptChains               int                          `yaml:"receipt_chains" json:"-"`                  // independent signed receipt chains (0=legacy default of 1; restart-only)
	CheckpointInterval          int                          `yaml:"checkpoint_interval"`                      // entries between signed checkpoints (default 1000)
	RetentionDays               int                          `yaml:"retention_days"`                           // auto-expire raw sidecars after N days (0=forever)
	Redact                      bool                         `yaml:"redact"`                                   // DLP on evidence before commit (default true)
	SignCheckpoints             bool                         `yaml:"sign_checkpoints"`                         // Ed25519 sign checkpoints (default true)
	MaxEntriesPerFile           int                          `yaml:"max_entries_per_file"`                     // rotate files (default 10000)
	FileMode                    os.FileMode                  `yaml:"file_mode" json:"-"`                       // evidence file permissions: 0600, 0640, or 0660 (default 0600)
	RawEscrow                   bool                         `yaml:"raw_escrow"`                               // encrypted raw detail sidecar (default false)
	EscrowPublicKey             string                       `yaml:"escrow_public_key"`                        // Legacy X25519 hex or prefixed hybrid public key for raw escrow
	SigningKeyPath              string                       `yaml:"signing_key_path"`                         // Ed25519 private key for checkpoint signing and action receipts
	ReceiptGroupPriorSignerKeys []string                     `yaml:"receipt_group_prior_signer_keys" json:"-"` // explicitly trusted prior group signers for key rotation
	RequireReceipts             bool                         `yaml:"require_receipts"`                         // fail closed when a required receipt cannot be emitted (default false)
	RequireContainmentEvidence  bool                         `yaml:"require_containment_evidence" json:"-"`    // require a verified containment posture binding before signed receipts start (default false; restart-only)
	PostureSignerKey            string                       `yaml:"posture_signer_key" json:"-"`              // pinned Ed25519 public key or public-key file for required containment evidence
	PostureSignerPublicKey      ed25519.PublicKey            `yaml:"-" json:"-"`                               // parsed at validation; runtime must not reopen PostureSignerKey
	Completeness                FlightRecorderCompleteness   `yaml:"completeness" json:"-"`                    // restart-only evidence completeness knobs
	EvidenceHealth              FlightRecorderEvidenceHealth `yaml:"evidence_health,omitempty" json:"-"`       // process-local evidence health monitoring
	Anchor                      FlightRecorderAnchor         `yaml:"anchor,omitempty" json:"-"`                // optional runtime receipt-chain anchoring
	// PostureSignerMLDSAKey is an optional ML-DSA-87 public key in hex. When set,
	// required containment evidence needs both signatures.
	PostureSignerMLDSAKey string `yaml:"posture_signer_mldsa_public_key,omitempty" json:"-"`
}

// EffectiveReceiptFormat returns the configured format with the legacy default.
func (f FlightRecorder) EffectiveReceiptFormat() string {
	if f.ReceiptFormat == "" {
		return ReceiptFormatLegacy
	}
	return f.ReceiptFormat
}

// ReceiptChainCount resolves the legacy omitted/zero setting to one chain.
func (f FlightRecorder) ReceiptChainCount() int {
	if f.ReceiptChains == 0 {
		return 1
	}
	return f.ReceiptChains
}

// EvidenceProvenance configures the private operator-owned material needed to
// open evidence commitments. It is intentionally separate from receipt
// signing configuration: this path names a symmetric HMAC keyring, never an
// Ed25519 signing key.
type EvidenceProvenance struct {
	CommitmentKeyringPath string `yaml:"commitment_keyring_path"`
}

type FlightRecorderCompleteness struct {
	HeartbeatInterval string `yaml:"heartbeat_interval"` // time.ParseDuration string, default 60s; startup-only
}

type FlightRecorderEvidenceHealth struct {
	Enabled           *bool  `yaml:"enabled"`
	SelfAuditInterval string `yaml:"self_audit_interval"`
	MaxAnchorLag      string `yaml:"max_anchor_lag"`
}

// FlightRecorderAnchor configures runtime anchoring. Setting exactly one anchor
// point (RekorURL or LocalLog) activates the loop; the remaining fields alone
// are inert.
type FlightRecorderAnchor struct {
	RekorURL         string  `yaml:"rekor_url"`
	RekorKeyPath     string  `yaml:"rekor_key_path"`
	LocalLog         string  `yaml:"local_log"`
	LogID            string  `yaml:"log_id"`
	Interval         string  `yaml:"interval"`
	ReceiptThreshold *uint64 `yaml:"receipt_threshold"`
}

const (
	DefaultFlightRecorderHeartbeatInterval = 60 * time.Second
	DefaultEvidenceHealthSelfAuditInterval = 30 * time.Second
	DefaultEvidenceHealthMaxAnchorLag      = 24 * time.Hour
	DefaultFlightRecorderAnchorInterval    = time.Hour
	DefaultFlightRecorderAnchorThreshold   = uint64(1000)
	DefaultDashboardSnapshotInterval       = 10 * time.Second
)

func (f FlightRecorder) HeartbeatIntervalDuration() time.Duration {
	raw := strings.TrimSpace(f.Completeness.HeartbeatInterval)
	if raw == "" {
		return DefaultFlightRecorderHeartbeatInterval
	}
	interval, err := time.ParseDuration(raw)
	if err != nil || interval <= 0 {
		return DefaultFlightRecorderHeartbeatInterval
	}
	return interval
}

// HeartbeatIntervalSecondsForReceipt returns the heartbeat cadence in whole
// seconds for the session_open receipt's audit field. HeartbeatIntervalDuration
// always yields a positive interval (empty, unparseable, or non-positive values
// fall back to the default), so this rounds to the nearest second and floors at
// 1: a sub-second cadence is never truncated to 0, which the field documents as
// "unset / heartbeats disabled".
func (f FlightRecorder) HeartbeatIntervalSecondsForReceipt() int {
	secs := int((f.HeartbeatIntervalDuration() + 500*time.Millisecond) / time.Second)
	if secs < 1 {
		secs = 1
	}
	return secs
}

func (f FlightRecorder) EvidenceHealthEnabled() bool {
	if !f.Enabled {
		return false
	}
	if f.EvidenceHealth.Enabled == nil {
		return true
	}
	return *f.EvidenceHealth.Enabled
}

func (f FlightRecorder) EvidenceSelfAuditIntervalDuration() time.Duration {
	raw := strings.TrimSpace(f.EvidenceHealth.SelfAuditInterval)
	if raw == "" {
		return DefaultEvidenceHealthSelfAuditInterval
	}
	interval, err := time.ParseDuration(raw)
	if err != nil {
		return DefaultEvidenceHealthSelfAuditInterval
	}
	if interval < 5*time.Second {
		return 5 * time.Second
	}
	if interval > 10*time.Minute {
		return 10 * time.Minute
	}
	return interval
}

func (f FlightRecorder) EvidenceMaxAnchorLagDuration() time.Duration {
	raw := strings.TrimSpace(f.EvidenceHealth.MaxAnchorLag)
	if raw == "" {
		return DefaultEvidenceHealthMaxAnchorLag
	}
	lag, err := time.ParseDuration(raw)
	if err != nil || lag < 0 {
		return DefaultEvidenceHealthMaxAnchorLag
	}
	return lag
}

func (f FlightRecorder) AnchorConfigured() bool {
	return strings.TrimSpace(f.Anchor.RekorURL) != "" || strings.TrimSpace(f.Anchor.LocalLog) != ""
}

func (f FlightRecorder) AnchorIntervalDuration() time.Duration {
	raw := strings.TrimSpace(f.Anchor.Interval)
	if raw == "" {
		return DefaultFlightRecorderAnchorInterval
	}
	interval, err := time.ParseDuration(raw)
	if err != nil || interval < 0 {
		return DefaultFlightRecorderAnchorInterval
	}
	return interval
}

func (f FlightRecorder) AnchorReceiptThreshold() uint64 {
	if f.Anchor.ReceiptThreshold == nil {
		return DefaultFlightRecorderAnchorThreshold
	}
	return *f.Anchor.ReceiptThreshold
}

// DashboardSnapshot configures the proxy-produced, read-only dashboard runtime
// snapshot. The enabled pointer preserves three states: omitted means "write
// when flight_recorder.dir is configured", explicit false disables it, and
// explicit true writes to the configured or derived path.
type DashboardSnapshot struct {
	Enabled  *bool  `yaml:"enabled,omitempty"`
	Path     string `yaml:"path,omitempty"`
	Interval string `yaml:"interval,omitempty"`
}

func (d DashboardSnapshot) EnabledWithRecorderDir(recorderDir string) bool {
	if d.Enabled != nil {
		return *d.Enabled
	}
	return strings.TrimSpace(recorderDir) != ""
}

func (d DashboardSnapshot) PathWithRecorderDir(recorderDir string) string {
	if strings.TrimSpace(d.Path) != "" {
		return d.Path
	}
	if strings.TrimSpace(recorderDir) == "" {
		return ""
	}
	return filepath.Join(recorderDir, "dashboard", "runtime-snapshot.json")
}

func (d DashboardSnapshot) IntervalDuration() time.Duration {
	raw := strings.TrimSpace(d.Interval)
	if raw == "" {
		return DefaultDashboardSnapshotInterval
	}
	interval, err := time.ParseDuration(raw)
	if err != nil || interval < time.Second {
		return DefaultDashboardSnapshotInterval
	}
	return interval
}

// MediationEnvelope configures sideband metadata on proxied requests.
// When enabled, pipelock injects a Pipelock-Mediation header (HTTP) or
// _meta["com.pipelock/mediation"] (MCP) carrying action type, verdict,
// actor identity, and receipt correlation ID. When Sign is also true,
// pipelock attaches an RFC 9421 HTTP Message Signature over a per-
// request component list, identified by the pipelock1 dictionary label
// so the pipelock signature coexists with any upstream sig1 / web-bot
// signature already on the request.
type MediationEnvelope struct {
	Enabled bool `yaml:"enabled"`

	// Sign enables RFC 9421 HTTP Message Signatures on outbound mediated
	// requests. HTTP only - MCP stdio cannot be signed in band.
	// Default false; explicit opt-in. When true, SigningKeyPath is
	// required and must load as an Ed25519 private key at startup and
	// on every hot reload. Reload failures abort the reload rather
	// than silently downgrading to unsigned.
	Sign bool `yaml:"sign"`

	// SigningKeyPath is the filesystem path to an Ed25519 private key
	// in the format accepted by signing.LoadPrivateKeyFile (the same
	// format used by receipt signing and flight recorder checkpoints).
	// The key is loaded fresh on every reload to support file rotation.
	// Capability separation: this path MUST live in pipelock's own
	// privilege domain; the agent must not have read access.
	SigningKeyPath string `yaml:"signing_key_path"`

	// KeyID is the opaque identifier emitted as the Signature-Input
	// keyid parameter. Verifiers use it to look up the corresponding
	// public key. Defaults to "pipelock-mediation-v1" when sign is
	// true and this field is empty.
	KeyID string `yaml:"key_id"`

	// SignedComponents declares the maximal RFC 9421 component list
	// that pipelock will sign. Supported values are "@method",
	// "@target-uri", "@authority", "content-digest", and
	// "pipelock-mediation". At request time the signer builds a
	// dynamic subset: content-digest is dropped on body-less requests,
	// and pipelock-mediation is skipped when the header is absent.
	// Defaults to ["@method", "@target-uri", "content-digest",
	// "pipelock-mediation"] when sign is true and this slice is empty.
	SignedComponents []string `yaml:"signed_components"`

	// CreatedSkewSeconds is the tolerance (in seconds) applied to the
	// created parameter on inbound verification. Not used on the
	// outbound signing path today but stored here so the config surface
	// is stable when inbound verify lands in a follow-up. Defaults to
	// 60 when sign is true and this field is zero.
	CreatedSkewSeconds int `yaml:"created_skew_seconds"`

	// MaxBodyBytes caps the amount of request body the signer will
	// buffer to compute Content-Digest when no upstream scanner has
	// already buffered it. Defaults to 1 MiB when sign is true and
	// this field is zero. Requests exceeding the cap are signed
	// without content-digest (the component is dropped from the
	// declared list for that request) rather than failing.
	MaxBodyBytes int `yaml:"max_body_bytes"`

	// SignatureExpires is the per-signature lifetime emitted by the
	// outbound signer (Go duration string, e.g. "5m"). Empty falls
	// back to the verifier's replay-cache window. The validator caps
	// this value at verify_inbound.replay_cache.window to bound the
	// emitted lifetime. Replay protection retains each nonce through
	// its signed expiry plus skew and refuses new nonces at capacity.
	SignatureExpires string `yaml:"signature_expires"`

	// ActorFormat controls emitted envelope actor values and inbound
	// verification strictness. "spiffe" emits SPIFFE IDs and requires
	// inbound verified actors to be SPIFFE IDs. "legacy" preserves the
	// older free-form actor string for migration.
	ActorFormat string `yaml:"actor_format"`
	TrustDomain string `yaml:"trust_domain"`

	// VerifyInbound requires incoming requests to carry a valid signed
	// mediation envelope from a trusted signer before pipelock strips and
	// replaces its own outbound envelope.
	VerifyInbound MediationEnvelopeVerifyInbound `yaml:"verify_inbound"`
}

type MediationEnvelopeVerifyInbound struct {
	Enabled     bool                          `yaml:"enabled"`
	TrustList   []MediationEnvelopeTrustedKey `yaml:"trust_list"`
	ReplayCache MediationEnvelopeReplayCache  `yaml:"replay_cache"`
}

type MediationEnvelopeTrustedKey struct {
	KeyID        string `yaml:"key_id"`
	PublicKey    string `yaml:"public_key"`
	WellKnownURL string `yaml:"well_known_url"`
	// TrustDomains, when non-empty, restricts which actor trust
	// domains a signed envelope may claim under this key_id. Empty
	// means "any trust domain" - the v2.4 migration default that lets
	// a single partner key sign for any actor. Production deployments
	// should pin each key to the specific federation peer's trust
	// domain(s) so a compromised partner cannot impersonate another.
	TrustDomains []string `yaml:"trust_domains"`
}

type MediationEnvelopeReplayCache struct {
	Window     string `yaml:"window"`
	MaxEntries int    `yaml:"max_entries"`
}

// TaintConfig configures exposure-based policy escalation for sessions that
// recently observed untrusted content.
type TaintConfig struct {
	Enabled                bool                 `yaml:"enabled"`
	AllowlistedDomains     []string             `yaml:"allowlisted_domains"`
	ExternalMCPServers     []string             `yaml:"external_mcp_servers,omitempty" json:"external_mcp_servers,omitempty"`
	TrustedMCPServers      []string             `yaml:"trusted_mcp_servers" json:"trusted_mcp_servers,omitempty"`
	MCPHTTPEndpoints       []string             `yaml:"mcp_http_endpoints,omitempty" json:"mcp_http_endpoints,omitempty"`
	MCPToolClasses         map[string]string    `yaml:"mcp_tool_classes,omitempty" json:"mcp_tool_classes,omitempty"`
	ProtectedPaths         []string             `yaml:"protected_paths"`
	ElevatedPaths          []string             `yaml:"elevated_paths"`
	TrustOverrides         []TaintTrustOverride `yaml:"trust_overrides"`
	Policy                 string               `yaml:"policy"`         // strict, balanced, permissive
	RecentSources          int                  `yaml:"recent_sources"` // bounded recent source history
	FailSafeClassification bool                 `yaml:"fail_safe_classification" json:"fail_safe_classification,omitempty"`
}

// TaintTrustsMCPServer reports whether MCP responses from serverName should be
// treated as operator-trusted source material for taint classification.
func (c *Config) TaintTrustsMCPServer(serverName string) bool {
	serverName = strings.TrimSpace(serverName)
	if c == nil || serverName == "" {
		return false
	}
	for _, trusted := range c.Taint.TrustedMCPServers {
		if strings.TrimSpace(trusted) == serverName {
			return true
		}
	}
	return false
}

// TaintDeclaresExternalMCPServer reports an operator-declared external source.
func (c *Config) TaintDeclaresExternalMCPServer(serverName string) bool {
	serverName = strings.TrimSpace(serverName)
	if c == nil || serverName == "" {
		return false
	}
	for _, name := range c.Taint.ExternalMCPServers {
		if strings.TrimSpace(name) == serverName {
			return true
		}
	}
	return false
}

// TaintTrustOverrideGraphQL constrains an HTTP taint trust override to
// GraphQL-over-HTTP JSON bodies whose every extracted operation has one of the
// allowed OperationTypes (for example, ["query"] for read-only access). Parse
// errors, opaque operations (such as APQ hashes), empty operation sets, and
// any disallowed operation in a document or batch fail closed.
type TaintTrustOverrideGraphQL struct {
	OperationTypes []string `yaml:"operation_types"`
}

// TaintTrustOverride grants a narrow, expiring trust exemption.
type TaintTrustOverride struct {
	Scope        string                     `yaml:"scope"`
	SourceMatch  string                     `yaml:"source_match"`
	ActionMatch  string                     `yaml:"action_match"`
	AfterHostile bool                       `yaml:"after_hostile,omitempty" json:"after_hostile,omitempty"`
	GraphQL      *TaintTrustOverrideGraphQL `yaml:"graphql,omitempty" json:",omitempty"`
	JSONFields   map[string][]string        `yaml:"json_fields,omitempty" json:",omitempty"`
	FormFields   map[string][]string        `yaml:"form_fields,omitempty" json:",omitempty"`
	ExpiresAt    time.Time                  `yaml:"expires_at"`
	GrantedBy    string                     `yaml:"granted_by"`
	Reason       string                     `yaml:"reason"`
}

// HasHTTPBodyConstraints reports whether the override requires inspecting an
// HTTP request body before it can match.
func (o TaintTrustOverride) HasHTTPBodyConstraints() bool {
	return o.GraphQL != nil || o.JSONFields != nil || o.FormFields != nil
}

// MCPBinaryIntegrity configures pre-spawn hash verification for MCP subprocesses.
type MCPBinaryIntegrity struct {
	Enabled          bool   `yaml:"enabled"`
	ManifestPath     string `yaml:"manifest_path"`     // path to hash manifest JSON
	Action           string `yaml:"action"`            // "block" or "warn" (default "block")
	RequireSignature bool   `yaml:"require_signature"` // verify detached manifest signature before use
	SignaturePath    string `yaml:"signature_path"`    // optional; default manifest_path + .sig
	TrustedSigner    string `yaml:"trusted_signer"`    // keystore identity used to verify manifest signature
	Keystore         string `yaml:"keystore"`          // optional; default ~/.pipelock
}

// MCPToolProvenance configures cryptographic provenance verification for MCP tools.
type MCPToolProvenance struct {
	Enabled     bool     `yaml:"enabled"`
	Action      string   `yaml:"action"`       // "block" or "warn" for missing provenance (default "warn")
	Mode        string   `yaml:"mode"`         // "pipelock", "sigstore", "any" (default "pipelock")
	TrustedKeys []string `yaml:"trusted_keys"` // Ed25519 public keys (pipelock mode)
	// TrustedMLDSAKeys are ML-DSA-87 public keys in hex. When any is set, a
	// pipelock-mode attestation also needs a signature from one of them.
	TrustedMLDSAKeys []string `yaml:"trusted_mldsa_keys,omitempty" json:",omitempty"`
	TrustedIssuers   []string `yaml:"trusted_issuers"`  // OIDC issuers (sigstore mode)
	TrustedSubjects  []string `yaml:"trusted_subjects"` // OIDC subjects (sigstore mode)
	OfflineOnly      bool     `yaml:"offline_only"`     // never call Sigstore APIs (default true)
}

// BehavioralBaseline configures the profile-then-lock behavioral analysis system.
type BehavioralBaseline struct {
	Enabled          bool     `yaml:"enabled"`
	LearningWindow   int      `yaml:"learning_window"`   // sessions to observe (default 10)
	DeviationAction  string   `yaml:"deviation_action"`  // "warn", "ask", "block" (default "warn")
	ProfileDir       string   `yaml:"profile_dir"`       // where to save/load profiles
	AutoRatify       bool     `yaml:"auto_ratify"`       // skip operator approval (default false, DANGEROUS)
	SensitivitySigma float64  `yaml:"sensitivity_sigma"` // stddev multiplier (default 2.0)
	LockDimensions   []string `yaml:"lock_dimensions"`   // metrics to enforce (default: all)
	PoisonResistance bool     `yaml:"poison_resistance"` // trim outlier sessions (default true)
	SeasonalityMode  string   `yaml:"seasonality_mode"`  // "none", "labeled", "time" (default "none")
}

// Airlock configures per-session quarantine with graduated tiers.
// Airlock restricts action classes (read vs write) rather than just upgrading
// scanner verdicts like adaptive enforcement does.
type Airlock struct {
	Enabled    bool              `yaml:"enabled"`
	Triggers   AirlockTriggers   `yaml:"triggers"`
	Timers     AirlockTimers     `yaml:"timers"`
	ToolFreeze AirlockToolFreeze `yaml:"tool_freeze"`
}

// AirlockTriggers configures automatic airlock activation from adaptive
// enforcement levels, scanner severity, or anomaly counts.
type AirlockTriggers struct {
	OnElevated           string `yaml:"on_elevated"`            // none|soft|hard|drain
	OnHigh               string `yaml:"on_high"`                // none|soft|hard|drain
	OnCritical           string `yaml:"on_critical"`            // none|soft|hard|drain
	OnSeverity           string `yaml:"on_severity"`            // rejected when set; airlock fires from on_elevated/on_high/on_critical
	AnomalyCount         int    `yaml:"anomaly_count"`          // rejected when nonzero; no anomaly-count trigger exists
	AnomalyWindowMinutes int    `yaml:"anomaly_window_minutes"` // rejected when nonzero; no anomaly-window trigger exists
}

// AirlockTimers configures per-tier duration before automatic de-escalation.
type AirlockTimers struct {
	SoftMinutes         int `yaml:"soft_minutes"`
	HardMinutes         int `yaml:"hard_minutes"`
	DrainMinutes        int `yaml:"drain_minutes"`
	DrainTimeoutSeconds int `yaml:"drain_timeout_seconds"`
}

// AirlockToolFreeze configures MCP tool inventory freeze behavior in hard tier.
type AirlockToolFreeze struct {
	SnapshotOnEntry  bool `yaml:"snapshot_on_entry"`  // capture immutable tool set on hard entry
	AllowCachedTools bool `yaml:"allow_cached_tools"` // allow calls to tools in the frozen snapshot
}

// AirlockTier constants for state machine transitions.
const (
	AirlockTierNone  = "none"
	AirlockTierSoft  = "soft"
	AirlockTierHard  = "hard"
	AirlockTierDrain = "drain"
)

// BrowserShield configures inline HTML/JS rewriting for agent browser sessions.
// Strips fingerprinting, extension probing, telemetry beacons, and agent traps
// from response bodies flowing through the proxy.
type BrowserShield struct {
	Enabled                bool     `yaml:"enabled"`
	Strictness             string   `yaml:"strictness"`               // minimal|standard|aggressive
	MaxShieldBytes         int      `yaml:"max_shield_bytes"`         // size limit for shielding
	OversizeAction         string   `yaml:"oversize_action"`          // block|scan_head|warn
	ExemptDomains          []string `yaml:"exempt_domains"`           // hostnames skipping Shield rewriting only; no partial-response bypass (validated, no paths)
	StripExtensionProbing  bool     `yaml:"strip_extension_probing"`  // strip chrome-extension:// URLs; no script is injected
	StripHiddenTraps       bool     `yaml:"strip_hidden_traps"`       // strip hidden DOM elements with instructions
	StripTrackingPixels    bool     `yaml:"strip_tracking_pixels"`    // strip 1x1 images and beacon calls
	InjectFingerprintShims bool     `yaml:"inject_fingerprint_shims"` // canvas/WebGL/audio defense shims
	TrackingDomains        []string `yaml:"tracking_domains"`         // EXACT hostnames; matched literally, so a wildcard is refused at load
}

// BrowserShield strictness constants.
const (
	ShieldStrictnessMinimal    = "minimal"
	ShieldStrictnessStandard   = "standard"
	ShieldStrictnessAggressive = "aggressive"
)

// BrowserShield oversize action constants.
const (
	ShieldOversizeBlock    = "block"
	ShieldOversizeScanHead = "scan_head"
	ShieldOversizeWarn     = "warn"
)

// DefaultRequestBodyBytes is the largest request body that is scanned unless the
// configuration says otherwise. A conversation of a million tokens is 4 to 8 MB of
// JSON before any image, and the agent sends all of it with every call.
const DefaultRequestBodyBytes = 16 * 1024 * 1024

// smallBudgetRequestBodyBytes is the limit for a file that states none, next to a
// reverse-proxy budget below the default.
const smallBudgetRequestBodyBytes = 5 * 1024 * 1024

// DefaultMaxImageBytes is the default cap on inbound image response size.
// Images larger than this are rejected before any parsing so decompression
// bombs cannot allocate unbounded memory. Matches the BrowserShield
// MaxShieldBytes default for consistency across response size limits.
const DefaultMaxImageBytes int64 = 5 * 1024 * 1024 // 5 MiB

// MediaPolicy configures transport-level handling of media responses
// (image/audio/video Content-Type). Pipelock is not a multimodal inspector:
// it cannot catch instructions embedded in pixels, audio frames, or video.
// Instead this section reduces exposure by stripping unused media types,
// checking that an image is the format it claims, enforcing size limits, and
// emitting exposure events so
// downstream taint / approval systems can react to rich media reaching an
// agent before a sensitive action.
//
// Boolean fields use *bool so omitting a field from YAML produces the
// documented default, not the zero value.
// Validate 6 states per boolean per the hard rule: omitted, YAML null/blank,
// explicit false, explicit true, reload with change, reload without change.
type MediaPolicy struct {
	// Enabled is the master switch for media policy enforcement. nil = true
	// (default enabled). When false, media responses pass through unchanged
	// and no exposure events are emitted.
	Enabled *bool `yaml:"enabled,omitempty"`

	// StripImages rejects all image/* Content-Type responses when true.
	// nil = false (default: allow images). Set true for
	// strict-mode agents that should never receive any image content.
	StripImages *bool `yaml:"strip_images,omitempty"`

	// StripAudio rejects all audio/* Content-Type responses when true.
	// nil = true (default: reject). Agents rarely need audio, and audio
	// is a plausible prompt-injection carrier through ASR transcription.
	StripAudio *bool `yaml:"strip_audio,omitempty"`

	// StripVideo rejects all video/* Content-Type responses when true.
	// nil = true (default: reject). Same rationale as StripAudio plus
	// frame extraction cost.
	StripVideo *bool `yaml:"strip_video,omitempty"`

	// AllowedImageTypes limits which image media types pass when StripImages
	// is false. Empty means DefaultAllowedImageTypes. SVG is
	// intentionally excluded because SVG is active content handled by the
	// browser shield pipeline, not a static image.
	AllowedImageTypes []string `yaml:"allowed_image_types,omitempty"`

	// StripImageMetadata removes JPEG APP1/APP2/APP13 segments and PNG text/eXIf
	// chunks. nil = false (default: deliver the image unchanged). It only
	// touches images the agent receives, so it doesn't stop a secret leaving;
	// request scanning does. Removing the EXIF orientation tag or color
	// profile can change how a picture looks.
	StripImageMetadata *bool `yaml:"strip_image_metadata,omitempty"`

	// DeliverCheckedSVG delivers an SVG response that passes the strict SVG
	// check when Browser Shield isn't rewriting that host. nil = true. The
	// check refuses scripts, handlers, outside fetches and anything it can't
	// parse, and the SVG is delivered byte for byte. Set false to refuse every
	// SVG that Browser Shield doesn't handle. SVG in an MCP tool result is
	// refused either way while media policy is on.
	DeliverCheckedSVG *bool `yaml:"deliver_checked_svg,omitempty"`

	// MaxImageBytes rejects image responses larger than this size in bytes,
	// measured at ingest before any parsing. Protects against decompression
	// bombs and excessive memory pressure. 0 means use DefaultMaxImageBytes.
	MaxImageBytes int64 `yaml:"max_image_bytes,omitempty"`

	// LogMediaExposure emits a "media_exposure" event for every allowed
	// media response. nil = true (default: log). These events feed the
	// upcoming taint/authority policy system as exposure signals.
	LogMediaExposure *bool `yaml:"log_media_exposure,omitempty"`
}

// DefaultAllowedImageTypes lists the image types delivered when
// MediaPolicy.AllowedImageTypes is empty: the static formats ordinary web
// pages use. internal/media checks that a body declared as one of these
// carries an allowed image format, so the label can't admit other content.
// SVG is never listed: it is active content, delivered only after the SVG
// check (DeliverCheckedSVG or Browser Shield).
var DefaultAllowedImageTypes = []string{
	"image/png",
	"image/jpeg",
	"image/webp",
	"image/avif",
	"image/gif",
	"image/x-icon",
	"image/vnd.microsoft.icon",
}

// ScanAPI configures the evaluation-plane HTTP listener.
// Disabled by default (Listen: ""). When enabled, serves POST /api/v1/scan
// on a dedicated port with independent timeouts and connection limits.
type ScanAPI struct {
	Listen          string             `yaml:"listen"`
	Auth            ScanAPIAuth        `yaml:"auth"`
	RateLimit       ScanAPIRateLimit   `yaml:"rate_limit"`
	MaxBodyBytes    int64              `yaml:"max_body_bytes"`
	FieldLimits     ScanAPIFieldLimits `yaml:"field_limits"`
	Timeouts        ScanAPITimeouts    `yaml:"timeouts"`
	ConnectionLimit int                `yaml:"connection_limit"`
	Kinds           ScanAPIKinds       `yaml:"kinds"`
}

// ScanAPIAuth holds bearer token credentials for the Scan API.
type ScanAPIAuth struct {
	BearerTokens []string `yaml:"bearer_tokens"`
}

// ScanAPIRateLimit configures per-client request rate limiting for the Scan API.
type ScanAPIRateLimit struct {
	RequestsPerMinute int `yaml:"requests_per_minute"`
	Burst             int `yaml:"burst"`
}

// ScanAPIFieldLimits caps the byte length of individual input fields in scan requests.
type ScanAPIFieldLimits struct {
	URL       int `yaml:"url"`
	Text      int `yaml:"text"`
	Content   int `yaml:"content"`
	Arguments int `yaml:"arguments"`
}

// ScanAPITimeouts controls per-request timing for the Scan API listener.
type ScanAPITimeouts struct {
	Read  string `yaml:"read"`
	Write string `yaml:"write"`
	Scan  string `yaml:"scan"`
}

// ScanAPIKinds selects which scan kinds are enabled on the Scan API.
// All kinds are enabled by default; set a field to false to disable it.
type ScanAPIKinds struct {
	URL             bool `yaml:"url"`
	DLP             bool `yaml:"dlp"`
	PromptInjection bool `yaml:"prompt_injection"`
	ToolCall        bool `yaml:"tool_call"`
}

// Learn governs the contract-compile observation pipeline. When Enabled,
// the proxy emits classification metadata into the recorder JSONL stream
// so the future compile pipeline can build a behavioral contract from
// it. All fields are reload-safe.
type Learn struct {
	Enabled    bool           `yaml:"enabled"`
	CaptureDir string         `yaml:"capture_dir"`
	Privacy    LearnPrivacy   `yaml:"privacy"`
	Inference  LearnInference `yaml:"inference"`
}

// LearnPrivacy controls the privacy budget on data flowing through the
// observation pipeline. The privacy enforcer (internal/contract/privacy,
// shipped in a later commit on this PR) consults these settings; PR 1.3
// only ships the schema + defaults + validation surface.
type LearnPrivacy struct {
	// SaltSource is a single string with an auto-detected resolver:
	//   "${VAR}"           -> env var lookup at runtime
	//   "file:/abs/path"   -> file contents at runtime (path validated at config-load)
	//   ""                 -> empty (fail-closed when classification needs salt)
	//   anything else      -> literal salt value (test/dev only)
	// No salt is stored in this string after Normalize; the resolver runs
	// at observation time, not config-load time.
	SaltSource string `yaml:"salt_source"`

	// PublicAllowlistDefault is reserved for a future canonical seed public
	// allowlist. The runtime does not consume it yet.
	PublicAllowlistDefault bool `yaml:"public_allowlist_default"`
}

// LearnInference governs the contract-compile inference engine
// (internal/contract/inference). The threshold constants (Wilson alpha,
// tau_brittle, tau_stable, headroom defaults) are NOT exposed here -
// they are part of the statistical contract and are hardcoded in the
// inference package. Floors ARE deployment-configurable because traffic
// volumes differ across deployments, and the floors are exposure gates
// rather than confidence thresholds.
type LearnInference struct {
	Floors        LearnInferenceFloors        `yaml:"floors"`
	Normalization LearnInferenceNormalization `yaml:"normalization"`
}

// Default values for the LearnInferenceFloors substruct. Mirrors the
// inference package's DefaultMinSessions / DefaultMinEvents /
// DefaultMinWindows so the config layer can resolve omitted floors to
// their effective values without importing the domain package.
// TestLearnInferenceFloorsDefaults_MatchInferencePackage in the test
// file imports inference and asserts the values agree.
const (
	defaultLearnFloorMinSessions = 5
	defaultLearnFloorMinEvents   = 20
	defaultLearnFloorMinWindows  = 3
)

// Default values for the LearnInferenceNormalization substruct. Mirrors
// the normalize package's DefaultDecideConfig / DefaultCapConfig
// values; sync test asserts they agree.
const (
	defaultLearnNormMinEvents             = 10
	defaultLearnNormMinDistinctValues     = 5
	defaultLearnNormEntropyThresholdBits  = 3.0
	defaultLearnNormCardinalityCapPerHost = 1000
	defaultLearnNormTailPromotionBlockPct = 5.0
)

// Resolved returns a copy of the floors substruct with any zero field
// replaced by its corresponding default. Used by policySemanticView so
// the canonical policy hash reflects effective floors, not literal
// YAML zeros: a YAML omitting the floors and a YAML setting them
// explicitly to 5/20/3 must hash identically because they describe the
// same effective policy.
func (f LearnInferenceFloors) Resolved() LearnInferenceFloors {
	if f.MinSessions == 0 {
		f.MinSessions = defaultLearnFloorMinSessions
	}
	if f.MinEvents == 0 {
		f.MinEvents = defaultLearnFloorMinEvents
	}
	if f.MinWindows == 0 {
		f.MinWindows = defaultLearnFloorMinWindows
	}
	return f
}

// Resolved returns a copy of the normalization substruct with any zero
// field replaced by its corresponding default. Same canonicalization
// contract as LearnInferenceFloors.Resolved.
func (n LearnInferenceNormalization) Resolved() LearnInferenceNormalization {
	if n.Algorithm == "" {
		n.Algorithm = LearnNormalizationAlgorithmV1
	}
	if n.MinEvents == 0 {
		n.MinEvents = defaultLearnNormMinEvents
	}
	if n.MinDistinctValues == 0 {
		n.MinDistinctValues = defaultLearnNormMinDistinctValues
	}
	if n.EntropyThresholdBits == 0 {
		n.EntropyThresholdBits = defaultLearnNormEntropyThresholdBits
	}
	if n.CardinalityCapPerHost == 0 {
		n.CardinalityCapPerHost = defaultLearnNormCardinalityCapPerHost
	}
	if n.TailPromotionBlockPct == 0 {
		n.TailPromotionBlockPct = defaultLearnNormTailPromotionBlockPct
	}
	return n
}

// LearnInferenceFloors mirrors inference.Floors at the YAML wire layer.
// Each field is the minimum count required before a rule may be
// classified `stable`. Missing or zero values resolve to the package
// defaults (5 / 20 / 3) at runtime via inference.Floors.Resolved().
// Negative values are rejected at config validation with a clear
// field-path error.
type LearnInferenceFloors struct {
	MinSessions int `yaml:"min_sessions"`
	MinEvents   int `yaml:"min_events"`
	MinWindows  int `yaml:"min_windows"`
}

// LearnNormalizationAlgorithmV1 is the canonical path-normalization
// algorithm name. Operators set learn.inference.normalization.algorithm
// to this string (or omit it, which means "use default at runtime").
// Anything else is rejected at config validation. A future algorithm
// bump adds a new constant and a version-gated dispatch in the
// inference package, never by relaxing the validator to accept
// arbitrary names.
const LearnNormalizationAlgorithmV1 = "frequency_weighted_entropy_v1"

// LearnInferenceNormalization mirrors normalize.DecideConfig and
// normalize.CapConfig at the YAML wire layer. Algorithm is locked to
// LearnNormalizationAlgorithmV1 today; future algorithm bumps go
// through a new constant + version-gated dispatch in the inference
// package, not by accepting arbitrary algorithm strings here. The
// numeric knobs are deployment-configurable (traffic volumes vary)
// but bounded so a misconfiguration cannot disable safety properties.
type LearnInferenceNormalization struct {
	// Algorithm names the normalization algorithm. The only accepted
	// value is LearnNormalizationAlgorithmV1 today; a future algorithm
	// bump will require schema changes in the inference package itself.
	Algorithm string `yaml:"algorithm"`

	// MinEvents is the minimum number of events that must be observed
	// in a (host, method, parent_prefix) bucket before any segment
	// position in that bucket is eligible for collapse. Default 10.
	MinEvents int `yaml:"min_events"`

	// MinDistinctValues is the minimum number of distinct segment
	// values at a given index before that position is eligible for
	// collapse. Default 5.
	MinDistinctValues int `yaml:"min_distinct_values"`

	// EntropyThresholdBits is the minimum frequency-weighted Shannon
	// entropy (in bits) at a given index for that position to be
	// collapsed. Below this threshold the segment retains as a
	// literal. Default 3.0.
	EntropyThresholdBits float64 `yaml:"entropy_threshold_bits"`

	// ReservedSegmentsExtra is the operator-supplied extension to the
	// canonical reserved-segment blocklist (admin/auth/... in
	// normalize.CanonicalReservedSegments()). Empty by default.
	// Operators may extend but cannot remove from the canonical list.
	ReservedSegmentsExtra []string `yaml:"reserved_segments_extra"`

	// CardinalityCapPerHost is the maximum number of distinct
	// path-families per host before overflow is bucketed into the
	// _other tail. Default 1000.
	CardinalityCapPerHost int `yaml:"cardinality_cap_per_host"`

	// TailPromotionBlockPct is the percentage of host-event traffic
	// that, if represented in the _other tail bucket, blocks
	// promotion of the contract without explicit accept_tail: true.
	// Default 5.0 (i.e., a contract with > 5% of events in tail
	// requires operator acknowledgement). Strict greater-than: a
	// tail at exactly the threshold does not block.
	TailPromotionBlockPct float64 `yaml:"tail_promotion_block_pct"`
}

// Lock mode constants control whether a promoted contract gates live
// proxy decisions. Live enforces, shadow only emits decisions/drift,
// capture never blocks. The default for an enabled lock is "shadow";
// operators must opt explicitly into "live".
const (
	LockModeLive    = "live"
	LockModeShadow  = "shadow"
	LockModeCapture = "capture"
)

// LearnLock governs the runtime that consumes a promoted active manifest
// and gates proxy decisions on it. The block is operational (excluded
// from the canonical policy hash) so two deployments that ratify the
// same contract but enforce in different modes do not produce diverging
// receipts. Settings are immutable across hot reload - the loader's
// fsnotify watcher runs against StoreDir, so changes to StoreDir or
// PinnedRootFingerprint require a process restart.
//
// When Enabled is false, the proxy never resolves an active contract
// and behaves identically to v2.3 (scanner-only). When Enabled is true,
// every required field below must be set; partial config is rejected at
// startup so a half-wired lock never silently downgrades to scanner-only.
type LearnLock struct {
	// Enabled toggles the lock runtime. Default false. Operators opt in
	// explicitly, mirroring the cautious-by-default stance for
	// security-sensitive features that observe agent behaviour.
	Enabled bool `yaml:"enabled"`

	// Mode controls the gate semantics.
	//   - "live"    - promoted contract gates proxy decisions
	//   - "shadow"  - contract evaluates and emits drift but never blocks
	//   - "capture" - contract path is silent (no signal, no receipts)
	// Empty Mode falls through to "shadow" so a misconfigured config
	// fails toward observation, not enforcement. Operators who want
	// live enforcement must say so.
	Mode string `yaml:"mode"`

	// StoreDir points at the contract store rooted at active.json + history/.
	// Required when Enabled is true. Must be an absolute path.
	StoreDir string `yaml:"store_dir"`

	// RosterPath is the absolute path to the deployment-level roster
	// JSON file that names which signing keys are authorised for which
	// purposes. Required when Enabled is true. The roster's root
	// fingerprint must match PinnedRootFingerprint.
	RosterPath string `yaml:"roster_path"`

	// Environment binds the lock runtime to a specific deployment
	// environment tuple. The store rejects active manifests whose env
	// tuple does not match, so a production cluster cannot accidentally
	// enforce a staging or wrong-tenant contract. Required when Enabled
	// is true.
	Environment LearnLockEnvironment `yaml:"environment"`

	// PinnedRootFingerprint is the canonical sha256 fingerprint of the
	// trust roster root key: "sha256:" followed by 64 lowercase hex
	// characters. Active manifests must chain to a roster signed by
	// this root; mismatch fails-closed at load. Required when Enabled
	// is true.
	PinnedRootFingerprint string `yaml:"pinned_root_fingerprint"`
	// PinnedRootMLDSAPublicKey is the independently trusted ML-DSA-87 roster root.
	PinnedRootMLDSAPublicKey string `yaml:"pinned_root_mldsa_public_key,omitempty"`
	// LegacyManifestHash pins the last accepted manifest before partner enrollment.
	LegacyManifestHash string `yaml:"legacy_manifest_hash,omitempty"`

	// MinimumSignatures is the minimum number of valid manifest
	// signatures required for the loader to accept an active.json.
	// Defaults to 1 when 0 or negative. Higher values require dual
	// control on promotes.
	MinimumSignatures int `yaml:"minimum_signatures"`
}

// EffectiveMode returns Mode resolved through the safety default.
// Empty/unknown modes resolve to "shadow" so a misconfigured lock
// observes rather than enforces.
func (l LearnLock) EffectiveMode() string {
	switch l.Mode {
	case LockModeLive, LockModeShadow, LockModeCapture:
		return l.Mode
	default:
		return LockModeShadow
	}
}

// EffectiveMinimumSignatures returns MinimumSignatures resolved through
// the safety default. Zero or negative values resolve to 1.
func (l LearnLock) EffectiveMinimumSignatures() int {
	if l.MinimumSignatures <= 0 {
		return 1
	}
	return l.MinimumSignatures
}

// Guard is the startup-only guard configuration section. It declares the
// network services a workload is granted access to, the named workload
// profiles that select state manifests, and the state manifests themselves.
// Guard is evaluated at startup; hot-reload changes to guard fields are
// ignored (they require a restart).
type Guard struct {
	Services  []GuardService  `yaml:"services,omitempty"`
	Profiles  []GuardProfile  `yaml:"profiles,omitempty"`
	Manifests []GuardManifest `yaml:"manifests,omitempty"`
}

// GuardService is a protocol-aware network service grant. Each service
// names an exact destination (protocol, host, port) that the workload is
// permitted to reach. The Protocol field is typed as a string in config
// and validated to be one of the recognized destination.Network values;
// this keeps the config layer free of runtime package imports.
type GuardService struct {
	Name     string `yaml:"name"`
	Protocol string `yaml:"protocol"` // "tcp" now; "udp" reserved
	Host     string `yaml:"host"`
	Port     uint16 `yaml:"port"`
}

// GuardProfile is a named workload profile. It selects one or more state
// manifests by name, binding a workload identity to its filesystem grants.
type GuardProfile struct {
	Name      string   `yaml:"name"`
	Manifests []string `yaml:"manifests"`
}

// GuardManifest declares the filesystem paths a workload may read or write.
// ReadOnly and ReadWrite are file grants; their long-standing plain-string
// shape therefore defaults to the narrower file type. ReadOnlyDirectories and
// ReadWriteDirectories are explicit subtree grants. Every path is explicit and
// absolute; no wildcards, no inference from the filesystem.
type GuardManifest struct {
	Name                 string   `yaml:"name"`
	ReadOnly             []string `yaml:"read_only,omitempty"`
	ReadOnlyDirectories  []string `yaml:"read_only_directories,omitempty"`
	ReadWrite            []string `yaml:"read_write,omitempty"`
	ReadWriteDirectories []string `yaml:"read_write_directories,omitempty"`
}
