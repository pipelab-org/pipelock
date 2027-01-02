// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/digestorigin"
	"github.com/luckyPipewrench/pipelock/internal/license"
	"github.com/luckyPipewrench/pipelock/internal/secperm"
	"gopkg.in/yaml.v3"
)

type loadOptions struct {
	resolveLicense            bool
	resolveRuntimeCredentials bool
	skipValidate              bool
	// fullValidate runs the daemon's validation without resolving the license.
	fullValidate              bool
	skipRuntimePathResolution bool
	policyBundle              bool
}

// Load reads, parses, defaults, and validates a Pipelock config file.
// If path is "-", the config is read from stdin. Runtime credential files are
// validated syntactically but are read only by LoadForRuntime or LoadReload.
func Load(path string) (*Config, error) {
	return load(path, loadOptions{resolveLicense: true})
}

// LoadForRuntime loads a config and resolves its runtime credential files.
// A configured file must be readable and valid even when an env token overrides it.
func LoadForRuntime(path string) (*Config, error) {
	return load(path, loadOptions{resolveLicense: true, resolveRuntimeCredentials: true})
}

// LoadBytes parses, defaults, and validates a Pipelock config from memory using
// the same post-read pipeline as Load. Relative companion-file paths resolve
// from the current working directory because there is no on-disk config path.
func LoadBytes(data []byte) (*Config, error) {
	copied := append([]byte(nil), data...)
	return loadBytes(copied, "<memory>", ".", loadOptions{resolveLicense: true})
}

// LoadPolicyBundleBytes parses, defaults, and validates a signed policy-bundle
// config from memory without reading ambient license state or materializing
// runtime-local companion paths. The resulting hash is a pure function of the
// signed payload bytes plus schema defaults, not of the publisher/follower CWD,
// environment, or filesystem.
func LoadPolicyBundleBytes(data []byte) (*Config, error) {
	copied := append([]byte(nil), data...)
	return loadBytes(copied, "<policy-bundle>", ".", loadOptions{
		resolveLicense:            false,
		skipRuntimePathResolution: true,
		policyBundle:              true,
	})
}

// LoadForRules reads config for rules subcommands. It preserves strict YAML
// parsing, defaults, path resolution, and the checks rules operations need. That
// is validateForRules and not the daemon's full validation. It intentionally
// skips license_file resolution because rules operations only need rules and
// trusted-key policy and may run as an unprivileged operator while runtime
// license material is service-owned.
func LoadForRules(path string) (*Config, error) {
	return load(path, loadOptions{resolveLicense: false})
}

// LoadForAuditLookup reads config for looking up past events. The redaction
// rules come from it, so it runs every check the daemon runs: a detector setting
// the daemon would refuse could otherwise let a secret through. It skips only
// license resolution, because the person reading a log on a shared install often
// cannot read the service's license.
func LoadForAuditLookup(path string) (*Config, error) {
	return load(path, loadOptions{resolveLicense: false, fullValidate: true})
}

// LoadForInspection reads config for read-only inspection surfaces (e.g. the
// dashboard's exemptions inventory). It keeps strict YAML parsing and defaults
// so the parsed config model is accurate, but intentionally does NOT resolve
// runtime-side external files (license/key/cert/token) and does NOT run full
// validation. A read-only inventory must not depend on, read, or fail to start
// because of unrelated referenced files it does not need — that would expand the
// inspection surface's privilege and operational dependencies. Malformed YAML
// still fails closed at the strict parse step.
func LoadForInspection(path string) (*Config, error) {
	return load(path, loadOptions{resolveLicense: false, skipValidate: true})
}

// LoadReload reads the source once and returns its raw-byte hash even when
// parsing or validation rejects it. Paths and environment remain daemon-owned.
func LoadReload(path string) (*Config, string, error) {
	return loadWithSourceHash(path, loadOptions{resolveLicense: true, resolveRuntimeCredentials: true})
}

func load(path string, opts loadOptions) (*Config, error) {
	cfg, _, err := loadWithSourceHash(path, opts)
	return cfg, err
}

func loadWithSourceHash(path string, opts loadOptions) (*Config, string, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
		if err != nil {
			return nil, "", fmt.Errorf("reading config from stdin: %w", err)
		}
	} else {
		data, err = readStableRegularFile(filepath.Clean(path))
		if err != nil {
			return nil, "", fmt.Errorf("reading config %s: %w", path, err)
		}
	}
	configDir := "."
	if path != "-" {
		configDir = filepath.Dir(path)
	}
	cfg, err := loadBytes(data, path, configDir, opts)
	return cfg, policyHashOrigin.Sum(data).String(), err
}

func loadBytes(data []byte, sourceName, configDir string, opts loadOptions) (*Config, error) {
	cfg := &Config{}
	// Strict parse: reject unknown top-level and nested fields so typos like
	// `sentinel_path` (should be `sentinel_file`) or `escalation_threshold`
	// misspelled as `threshold` fail loud at startup instead of being
	// silently dropped and leaving security features inert. yaml.v3 reports
	// the offending line and field name in the error message.
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing config %s: %w", sourceName, clarifyRemovedField(err))
	}
	// Reject trailing documents. yaml.v3 Decoder.Decode consumes exactly one
	// document per call, so a config with `---`-separated extra documents
	// would otherwise silently load only the first. That is a bypass vector:
	// an attacker who can inject a leading document could shadow the real
	// config. Require a single document.
	var extra yaml.Node
	if err := decoder.Decode(&extra); err == nil {
		return nil, fmt.Errorf("parsing config %s: multiple YAML documents not supported (pipelock config must be a single document)", sourceName)
	} else if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing config %s: %w", sourceName, err)
	}
	// Check before defaults or license gating can replace or remove invalid
	// values, including values in disabled features and named agent profiles.
	if err := cfg.validateFiniteNumbers(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	// Reject reserved but unenforced limits before license gating can strip an
	// unlicensed named profile. Security-invalid configuration must never become
	// valid merely because another stage removes the profile first.
	if err := cfg.ValidateReservedDoWLimits(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	raw, err := parseRawConfigMap(data)
	if err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	if err := validateExplicitEntropyThreshold(raw, cfg); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	// Reject selectors in agent profiles before license gating can strip them.
	if err := cfg.validateAgentToolPolicyCallerSelectors(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	if opts.policyBundle {
		if err := cfg.MCPToolPolicy.ValidateNoCallerSelectors(conductorToolPolicyPath); err != nil {
			return nil, err
		}
	}

	cfg.rawBytes = data

	// Reconcile the deprecated mcp_tool_scanning.new_tool_action alias into
	// new_tool_admission before defaults or hashing see the field.
	if err := reconcileNewToolAdmissionAlias(raw, cfg); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	// Detect omitted security booleans via raw YAML introspection and
	// default them to true (fail-closed). Must run before ApplyDefaults().
	applySecurityDefaults(data, cfg, opts.policyBundle)
	sourceLabel := sourceName
	if sourceName == "-" {
		sourceLabel = "stdin (no config file)"
	}
	for i := range cfg.mcpCompatibilityWarnings {
		cfg.mcpCompatibilityWarnings[i].Message = fmt.Sprintf("config %q: %s", sourceLabel, cfg.mcpCompatibilityWarnings[i].Message)
	}

	cfg.ApplyDefaults()
	cfg.runtimeConfigDir = configDir
	if err := cfg.validateKillSwitchTokenSource(); err != nil {
		return nil, err
	}

	// Validate named-agent sandbox overrides and local agent MCP tool policies
	// before the enterprise license gate can strip named profiles. A
	// configuration must not become valid merely because its currently
	// unavailable edition would ignore the bad profile. Conductor policy
	// bundles do not carry active agent profiles and keep their existing
	// loader acceptance.
	cfg.hasStrictAgentInheritingRequestLimit = cfg.HasStrictAgentInheritingRequestLimit()
	if !opts.skipValidate && (opts.resolveLicense || opts.policyBundle || opts.fullValidate) {
		if err := cfg.validateAgentSandboxOverrides(time.Now()); err != nil {
			return nil, fmt.Errorf("invalid config: %w", err)
		}
		if err := cfg.ValidateAgentStrictRequestLimits(); err != nil {
			return nil, fmt.Errorf("invalid config: %w", err)
		}
		if !opts.policyBundle {
			if err := cfg.validateAgentMCPToolPolicies(); err != nil {
				return nil, fmt.Errorf("invalid config: %w", err)
			}
		}
	}

	if opts.resolveLicense {
		// Resolve license key from multiple sources. Priority:
		// - PIPELOCK_LICENSE_KEY env var (containers, CI)
		// - license_file config field (file path, read at startup)
		// - license_key config field (inline YAML, lowest priority)
		if err := cfg.resolveLicenseKey(configDir); err != nil {
			return nil, fmt.Errorf("license key: %w", err)
		}
		cfg.resolveLicenseIntermediate(configDir)
		if cfg.LicenseMLDSAPublicKeyFile != "" && !filepath.IsAbs(cfg.LicenseMLDSAPublicKeyFile) {
			cfg.LicenseMLDSAPublicKeyFile = filepath.Join(configDir, cfg.LicenseMLDSAPublicKeyFile)
		}
		cfg.LicenseMLDSARoots = license.ResolveMLDSARoots(cfg.LicenseMLDSAPublicKeyFile)
		cfg.resolveLicenseRuntimeVerification()

		// Soft-gate premium features: disable agents section if no license key.
		if EnforceLicenseGateFunc != nil {
			EnforceLicenseGateFunc(cfg)
		}
	} else {
		cfg.LicenseKey = ""
		cfg.LicenseFile = ""
		cfg.LicenseCRLFile = ""
		cfg.LicenseIntermediateFile = ""
		cfg.LicenseIntermediateCert = nil
		cfg.LicenseIntermediateLoadError = ""
		cfg.LicenseRequireIntermediate = nil
		cfg.LicenseRequireIntermediateResolved = false
		cfg.LicenseRequireIntermediateEnvError = ""
		cfg.LicenseCRLMaxAge = ""
		cfg.LicenseCRLMaxAgeResolved = license.DefaultCRLMaxAge
		cfg.LicenseCRLMaxAgeError = ""
		cfg.LicensePublicKey = ""
		cfg.LicenseMLDSAPublicKeyFile = ""
		cfg.LicenseMLDSARoots = nil
	}

	if !opts.skipRuntimePathResolution {
		// Resolve the audit file against the config location. Lifecycle commands
		// and the server must use the same sink even when they run from different
		// working directories.
		if cfg.Logging.File != "" && !filepath.IsAbs(cfg.Logging.File) {
			cfg.Logging.File = filepath.Join(configDir, cfg.Logging.File)
		}

		// Resolve relative secrets_file path relative to config file directory.
		if cfg.DLP.SecretsFile != "" && !filepath.IsAbs(cfg.DLP.SecretsFile) {
			cfg.DLP.SecretsFile = filepath.Join(configDir, cfg.DLP.SecretsFile)
		}
		if cfg.EvidenceProvenance.CommitmentKeyringPath != "" && !filepath.IsAbs(cfg.EvidenceProvenance.CommitmentKeyringPath) {
			cfg.EvidenceProvenance.CommitmentKeyringPath = filepath.Join(configDir, cfg.EvidenceProvenance.CommitmentKeyringPath)
		}

		// Resolve relative CA cert/key paths relative to config file directory.
		// This ensures TLS interception works under systemd (CWD=/), containers,
		// and when --config points to a non-local path.
		if cfg.TLSInterception.CACertPath != "" && !filepath.IsAbs(cfg.TLSInterception.CACertPath) {
			cfg.TLSInterception.CACertPath = filepath.Join(configDir, cfg.TLSInterception.CACertPath)
		}
		if cfg.TLSInterception.CAKeyPath != "" && !filepath.IsAbs(cfg.TLSInterception.CAKeyPath) {
			cfg.TLSInterception.CAKeyPath = filepath.Join(configDir, cfg.TLSInterception.CAKeyPath)
		}

		// Resolve relative file_sentry.watch_paths against config file directory.
		// "." in the config means the project directory, not whatever CWD the
		// process happens to have (systemd sets CWD=/, containers vary).
		//
		// Relative paths with ".." traversal are rejected to prevent
		// unintentional escapes. Absolute paths are allowed as-is since the
		// user explicitly chose the target directory.
		for i, wp := range cfg.FileSentry.WatchPaths {
			p := wp.Path
			if !filepath.IsAbs(p) {
				resolved := filepath.Clean(filepath.Join(configDir, p))
				// Verify the resolved path is still under the config directory.
				// filepath.Rel returns a ".." prefix if the target escapes.
				rel, err := filepath.Rel(configDir, resolved)
				// Separator-aware escape check: exact ".." or a path segment
				// starting with ".." + os.PathSeparator. Plain HasPrefix(rel, "..")
				// would reject valid names like "..cache" inside the config dir.
				if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
					return nil, fmt.Errorf("file_sentry: watch_paths[%d] %q escapes config directory (use absolute path instead)", i, p)
				}
				cfg.FileSentry.WatchPaths[i].Path = resolved
			} else {
				cfg.FileSentry.WatchPaths[i].Path = filepath.Clean(p)
			}
		}
	}

	if opts.resolveRuntimeCredentials {
		if err := cfg.ResolveRuntimeCredentials(); err != nil {
			return nil, err
		}
	}

	if !opts.skipValidate {
		if opts.resolveLicense || opts.policyBundle || opts.fullValidate {
			if err := cfg.Validate(); err != nil {
				return nil, fmt.Errorf("invalid config: %w", err)
			}
			// An expired containment grant is a lapsed grant, not a broken
			// file: drop it from the effective set before the policy hash is
			// taken so it is never exposed, and keep it recorded for the
			// runtime to report.
			if _, err := cfg.LapseExpiredScannerExceptions(time.Now()); err != nil {
				return nil, fmt.Errorf("invalid config: %w", err)
			}
			if _, err := cfg.LapseExpiredContainmentGrants(time.Now()); err != nil {
				return nil, fmt.Errorf("invalid config: %w", err)
			}
		} else {
			if err := cfg.validateForRules(); err != nil {
				return nil, fmt.Errorf("invalid rules config: %w", err)
			}
		}
	}
	cfg.canonicalHashCache = &canonicalHashCacheHolder{}
	cfg.canonicalRedactionKeyCache = &canonicalHashCacheHolder{}

	// Eagerly warm the canonical policy hash cache so the hash is
	// computed once against the post-Validate / post-ApplyDefaults
	// snapshot that Load guarantees is immutable to the caller. Every
	// subsequent CanonicalPolicyHash() call (reload, emitter wiring,
	// per-request stamping) reads the same memoised value without
	// observing any post-Load mutation. Documented in
	// CanonicalPolicyHash's godoc; this is the Load-time half of the
	// "Config is frozen after Load" contract.
	_ = cfg.CanonicalPolicyHash()

	return cfg, nil
}

type retiredPromptInjectionError struct {
	fields []string
	cause  error
}

func (e *retiredPromptInjectionError) reason() string {
	return "retired config keys (" + strings.Join(e.fields, ", ") +
		"); use prompt_injection_detection.enabled and prompt_injection_detection.action for global wording settings"
}

func (e *retiredPromptInjectionError) Error() string { return e.reason() + ": " + e.cause.Error() }
func (e *retiredPromptInjectionError) Unwrap() error { return e.cause }

// RetiredPromptInjectionReason exposes the migration hint without including the
// underlying YAML error, which may contain sensitive configuration values.
func RetiredPromptInjectionReason(err error) (string, bool) {
	var retired *retiredPromptInjectionError
	if !errors.As(err, &retired) {
		return "", false
	}
	return retired.reason(), true
}

// clarifyRemovedField turns yaml.v3's generic unknown-field error into an
// actionable migration error for fields that were removed because the runtime
// never enforced them. Each entry names the yaml key and the struct type the
// strict decoder reports it against, so an operator carrying a stale key on
// upgrade gets "remove it" guidance instead of a bare "field not found".
func clarifyRemovedField(err error) error {
	var yamlErr *yaml.TypeError
	if errors.As(err, &yamlErr) {
		var fields []string
		for _, key := range []string{"checkers", "surfaces"} {
			for _, detail := range yamlErr.Errors {
				_, message, _ := strings.Cut(detail, ": ")
				if message == "field "+key+" not found in type config.PromptInjectionDetection" {
					fields = append(fields, "prompt_injection_detection."+key)
					break
				}
			}
		}
		if len(fields) > 0 {
			return &retiredPromptInjectionError{fields: fields, cause: err}
		}
	}
	type removed struct {
		key  string
		typ  string
		note string
	}
	for _, r := range []removed{
		{"max_retries_per_endpoint", "config.BudgetConfig", ""},
		{"fan_out_limit", "config.BudgetConfig", ""},
		{"fan_out_window_seconds", "config.BudgetConfig", ""},
		// volume_spike_ratio never had a consumer: the session profiler
		// implements domain-burst detection only and never compared bytes
		// against this ratio. It appears both at the top-level
		// session_profiling block and as a per-agent override.
		{"volume_spike_ratio", "config.SessionProfiling", "session_profiling.volume_spike_ratio"},
		{"volume_spike_ratio", "config.AgentSessionProf", "agents.<name>.session_profiling.volume_spike_ratio"},
	} {
		if strings.Contains(err.Error(), "field "+r.key+" not found in type "+r.typ) {
			name := r.note
			if name == "" {
				name = r.key
			}
			return fmt.Errorf("%s was removed because it was not enforced; remove it from the config: %w", name, err)
		}
	}
	return err
}

func (c *Config) validateForRules() error {
	if err := c.validateMode(); err != nil {
		return err
	}
	if err := c.validateDLPPatternConfig(nil); err != nil {
		return err
	}
	var warnings []Warning
	if err := c.validateResponseScanning(&warnings); err != nil {
		return err
	}
	if err := c.validateRules(); err != nil {
		return err
	}
	return nil
}

func readStableRegularFile(path string) ([]byte, error) {
	path = filepath.Clean(path)
	before, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	after, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !after.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file after read")
	}
	if before.Size() != after.Size() ||
		!before.ModTime().Equal(after.ModTime()) ||
		before.Mode().Perm() != after.Mode().Perm() {
		return nil, fmt.Errorf("file changed while reading; retrying on next reload event")
	}
	return data, nil
}

// resolveLicenseIntermediate populates LicenseIntermediateCert from
// license_intermediate_file, resolving relative paths against configDir.
// Empty/omitted means legacy direct-root verification.
func (c *Config) resolveLicenseIntermediate(configDir string) {
	if strings.TrimSpace(c.LicenseIntermediateFile) == "" {
		c.LicenseIntermediateFile = ""
		c.LicenseIntermediateCert = nil
		c.LicenseIntermediateLoadError = ""
		return
	}
	p := c.LicenseIntermediateFile
	if !filepath.IsAbs(p) {
		p = filepath.Join(configDir, p)
	}
	p = filepath.Clean(p)
	data, err := license.LoadIntermediateCertFile(p)
	if err != nil {
		c.LicenseIntermediateFile = p
		c.LicenseIntermediateLoadError = err.Error()
		c.LicenseIntermediateCert = []byte("configured intermediate certificate unavailable")
		return
	}
	c.LicenseIntermediateFile = p
	c.LicenseIntermediateCert = data
	c.LicenseIntermediateLoadError = ""
}

// resolveLicenseRuntimeVerification folds the env-provided CRL path and verifier
// public key into the Config when not set inline, mirroring the fallbacks that
// VerifyFleetWithIntermediate / checkAssessLicense already apply at startup. This
// keeps runtime license enforcement (CRL watcher, expiry timer, reload
// re-verification — all of which read the resolved Config, not the env) in sync
// with startup verification. Inline config values win; env is a fallback only.
func (c *Config) resolveLicenseRuntimeVerification() {
	if c.LicenseCRLFile == "" {
		if env := strings.TrimSpace(os.Getenv(EnvLicenseCRLFile)); env != "" {
			c.LicenseCRLFile = env
		}
	}
	if c.LicensePublicKey == "" {
		if env := strings.TrimSpace(os.Getenv(EnvLicensePublicKey)); env != "" {
			c.LicensePublicKey = env
		}
	}
	c.resolveLicenseRequireIntermediate()
	c.resolveLicenseCRLMaxAge()
}

// resolveLicenseCRLMaxAge materializes the effective CRL freshness window into
// LicenseCRLMaxAgeResolved so runtime consumers read the same window the startup
// gate uses. An explicit config field wins; otherwise the env
// (EnvLicenseCRLMaxAge) is consulted. Unlike the require toggle, the fail-safe
// here is the DEFAULT, never "no check": a malformed or non-positive value is
// recorded (LicenseCRLMaxAgeError, surfaced as a WARNING) and clamped to
// DefaultCRLMaxAge. A value that parses but is <= 0 would DISABLE freshness if
// passed through, so it is treated as a misconfiguration and clamped too — a
// configured knob must never be able to turn the freshness gate off.
func (c *Config) resolveLicenseCRLMaxAge() {
	raw := strings.TrimSpace(c.LicenseCRLMaxAge)
	if raw == "" {
		if env := strings.TrimSpace(os.Getenv(EnvLicenseCRLMaxAge)); env != "" {
			raw = env
		}
	}
	if raw == "" {
		c.LicenseCRLMaxAgeResolved = license.DefaultCRLMaxAge
		c.LicenseCRLMaxAgeError = ""
		return
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		c.LicenseCRLMaxAgeResolved = license.DefaultCRLMaxAge
		c.LicenseCRLMaxAgeError = fmt.Sprintf("%q is not a valid duration", raw)
		return
	}
	if d <= 0 {
		c.LicenseCRLMaxAgeResolved = license.DefaultCRLMaxAge
		c.LicenseCRLMaxAgeError = fmt.Sprintf("%q must be a positive duration", raw)
		return
	}
	c.LicenseCRLMaxAgeResolved = d
	c.LicenseCRLMaxAgeError = ""
}

// resolveLicenseRequireIntermediate materializes the effective
// require-intermediate value into LicenseRequireIntermediateResolved so runtime
// consumers (CRL watcher, reload classifier, EnforceLicenseGate) read the same
// value the startup gate uses. An explicit config field wins; otherwise the env
// is consulted. A malformed env value is recorded
// (LicenseRequireIntermediateEnvError) and resolved to TRUE — fail closed to the
// strictest interpretation: an operator who set this env was trying to ENABLE
// require mode, so a typo must never silently re-open the direct-root fallback.
// Validate surfaces the error as a WARNING and the free proxy never crashes on a
// license-trust misconfiguration (require=true + no intermediate just disables
// paid surfaces), so failing closed here is safe and matches operator intent.
func (c *Config) resolveLicenseRequireIntermediate() {
	if c.LicenseRequireIntermediate != nil {
		c.LicenseRequireIntermediateResolved = *c.LicenseRequireIntermediate
		c.LicenseRequireIntermediateEnvError = ""
		return
	}
	raw, ok := os.LookupEnv(EnvLicenseRequireIntermediate)
	if !ok {
		c.LicenseRequireIntermediateResolved = false
		c.LicenseRequireIntermediateEnvError = ""
		return
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		c.LicenseRequireIntermediateResolved = false
		c.LicenseRequireIntermediateEnvError = ""
		return
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		// Fail closed: a malformed enable-toggle resolves to ON, never OFF, so a
		// typo cannot silently re-enable the legacy direct-root fallback.
		c.LicenseRequireIntermediateResolved = true
		c.LicenseRequireIntermediateEnvError = fmt.Sprintf("%q is not a boolean", raw)
		return
	}
	c.LicenseRequireIntermediateResolved = v
	c.LicenseRequireIntermediateEnvError = ""
}

// resolveLicenseKey populates LicenseKey from the highest-priority source:
// env var > license_file > inline license_key. The configDir is used to
// resolve relative license_file paths.
func (c *Config) resolveLicenseKey(configDir string) error {
	// Env var takes highest priority. Trim before checking so that a
	// whitespace-only value (e.g. trailing newline) falls through to
	// lower-priority sources instead of winning with an empty token.
	if envKey := strings.TrimSpace(os.Getenv(EnvLicenseKey)); envKey != "" {
		c.LicenseKey = envKey
		return nil
	}

	// File path: read token from the file.
	if c.LicenseFile != "" {
		p := c.LicenseFile
		if !filepath.IsAbs(p) {
			p = filepath.Join(configDir, p)
		}
		p = filepath.Clean(p)
		// Reject non-regular files (FIFOs, devices) that could hang
		// startup, and oversized files to match the shared v1/v2 license token size limit.
		const maxLicenseFileBytes = int64(license.MaxTokenFileBytes)
		info, err := os.Stat(p)
		if err != nil {
			return fmt.Errorf("stat license_file %s: %w", c.LicenseFile, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("license_file %s must be a regular file", c.LicenseFile)
		}
		// Reject group-write/execute and all other access. Group-read
		// (0o040) is allowed for k8s Secret volumes where fsGroup adds
		// group-read automatically.
		if secperm.TooPermissive(info.Mode().Perm(), 0o037) {
			return fmt.Errorf("license_file %s is too permissive (mode %04o): restrict to 0600 or 0640",
				c.LicenseFile, info.Mode().Perm())
		}
		if info.Size() > maxLicenseFileBytes {
			return fmt.Errorf("license_file %s exceeds %d bytes", c.LicenseFile, maxLicenseFileBytes)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return fmt.Errorf("reading license_file %s: %w", c.LicenseFile, err)
		}
		token := strings.TrimSpace(string(data))
		if token == "" {
			return fmt.Errorf("license_file %s is empty", c.LicenseFile)
		}
		c.LicenseKey = token
		return nil
	}

	// Inline license_key from YAML stays as-is (already parsed).
	return nil
}

// Hash returns the SHA256 hex digest of the raw config file bytes.
// Returns "defaults" if the config was created via Defaults() (no file).
func (c *Config) Hash() string {
	if c.rawBytes == nil {
		return HashDefaults
	}
	return policyHashOrigin.Sum(c.rawBytes).String()
}

// policyHashOrigin records the policy hashes this package computes, so the
// receipt content boundary excludes them as generated values while a
// caller-chosen hash with the same spelling stays content.
var policyHashOrigin = digestorigin.NewIssuer("config.policy_hash")
