// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/datalabel"
	"github.com/luckyPipewrench/pipelock/internal/redact"
)

func TestCanonicalPolicyHash_MediaDefaults(t *testing.T) {
	t.Parallel()
	baseline := canonicalHashOf(t, nil)
	for _, tc := range []struct {
		name string
		set  func(*Config)
	}{
		{"explicit metadata default", func(c *Config) {
			strip := false
			c.MediaPolicy.StripImageMetadata = &strip
		}},
		{"explicit SVG default", func(c *Config) {
			deliver := true
			c.MediaPolicy.DeliverCheckedSVG = &deliver
		}},
		{"explicit image defaults", func(c *Config) {
			c.MediaPolicy.AllowedImageTypes = append([]string(nil), DefaultAllowedImageTypes...)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := canonicalHashOf(t, tc.set); got != baseline {
				t.Error("explicit media default changed policy identity")
			}
		})
	}

	// Before these defaults changed, an omitted media policy was hashed as
	// nil/empty fields. Keep that old projection distinct from today's policy.
	cfg := Defaults()
	legacy := cfg.policySemanticView()
	legacy.MediaPolicy = cfg.MediaPolicy
	data, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if old := policyHashOrigin.Sum(data).String(); old == baseline {
		t.Error("new media defaults retain the legacy omitted-policy identity")
	}
	for _, tc := range []struct {
		name string
		set  func(*Config)
	}{
		{"metadata removal", func(c *Config) {
			strip := true
			c.MediaPolicy.StripImageMetadata = &strip
		}},
		{"SVG refused", func(c *Config) {
			deliver := false
			c.MediaPolicy.DeliverCheckedSVG = &deliver
		}},
		{"narrow image list", func(c *Config) {
			c.MediaPolicy.AllowedImageTypes = []string{"image/png", "image/jpeg"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := canonicalHashOf(t, tc.set); got == baseline {
				t.Error("changed media enforcement retained policy identity")
			}
		})
	}
}

// Test-local constants for envelope signing field values that repeat
// across sensitivity / reload tests. goconst fires at 3+ occurrences
// per repo policy; extract here rather than inline.
const (
	testEnvelopeKeyIDV1 = "pipelock-mediation-v1"
	testEnvelopeKeyIDV2 = "pipelock-mediation-v2"
)

// canonicalHashOf builds a fresh Config from Defaults(), applies mut, and
// returns the canonical policy hash computed on that value. Using a fresh
// value every time avoids any interaction with the atomic cache - that
// way each subtest observes a true recomputation.
func canonicalHashOf(t *testing.T, mut func(*Config)) string {
	t.Helper()
	cfg := Defaults()
	if mut != nil {
		mut(cfg)
	}
	// Use the uncached computation path so tests exercise the full
	// marshal + hash pipeline on every call. The cached wrapper is
	// tested separately in TestCanonicalPolicyHash_Cached.
	return cfg.computeCanonicalPolicyHash()
}

func TestCanonicalPolicyHash_Deterministic(t *testing.T) {
	t.Parallel()

	h1 := canonicalHashOf(t, nil)
	h2 := canonicalHashOf(t, nil)
	if h1 != h2 {
		t.Errorf("Defaults() canonical hash not deterministic:\n  h1 = %s\n  h2 = %s", h1, h2)
	}
	if len(h1) != 64 {
		t.Errorf("canonical hash length = %d, want 64 (hex-encoded SHA-256)", len(h1))
	}
}

func TestCanonicalPolicyHash_CredentialAudienceCarriers(t *testing.T) {
	t.Parallel()
	baseline := canonicalHashOf(t, nil)
	for _, mask := range []uint32{0, CredentialAudienceCarrierAuthorizationBearer} {
		changed := canonicalHashOf(t, func(cfg *Config) {
			found := false
			for i := range cfg.DLP.Patterns {
				if cfg.DLP.Patterns[i].Name == "JWT Token" {
					cfg.DLP.Patterns[i].CredentialAudienceCarrierMask = mask
					found = true
				}
			}
			if !found {
				t.Fatal("control: JWT pattern missing")
			}
		})
		if changed == baseline {
			t.Errorf("carrier mask %d did not change policy identity", mask)
		}
	}
}

func TestCanonicalPolicyHash_Cached(t *testing.T) {
	t.Parallel()

	cfg := Defaults()
	h1 := cfg.CanonicalPolicyHash()
	h2 := cfg.CanonicalPolicyHash()
	if h1 != h2 {
		t.Errorf("cached canonical hash diverged: %s vs %s", h1, h2)
	}
	// The cache must return the same value as an uncached compute for
	// the same Config shape.
	if want := cfg.computeCanonicalPolicyHash(); h1 != want {
		t.Errorf("cached = %s, uncached = %s; should match", h1, want)
	}
}

func TestCanonicalPolicyHash_ConcurrentFirstTouch(t *testing.T) {
	cfg := Defaults()
	want := cfg.computeCanonicalPolicyHash()

	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 64 {
				if got := cfg.CanonicalPolicyHash(); got != want {
					t.Errorf("CanonicalPolicyHash() = %s, want %s", got, want)
				}
			}
		}()
	}
	wg.Wait()
}

func TestCanonicalPolicyHash_NoiseFieldsDoNotAffect(t *testing.T) {
	t.Parallel()

	base := canonicalHashOf(t, nil)

	cases := []struct {
		name string
		mut  func(*Config)
	}{
		{
			name: "metrics_listen",
			mut:  func(c *Config) { c.MetricsListen = ":19997" },
		},
		{
			name: "containment.metrics_exposure",
			mut: func(c *Config) {
				c.Containment.MetricsExposure = &ContainmentMetricsExposure{
					AllowFullMetrics:   true,
					AllowedSourceCIDRs: []string{"192.0.2.42/32"},
					Owner:              "observability",
					Reason:             "Prometheus scrape",
					ExpiresAt:          time.Now().UTC().AddDate(10, 0, 0).Format(time.RFC3339),
				}
			},
		},
		{
			// fetch_proxy.listen is operational plumbing - rebinding the
			// port does not change any enforcement decision. Explicitly
			// excluded in policySemanticView so ops can move the listen
			// address without shifting ph. See canonical.go.
			name: "fetch_proxy.listen",
			mut:  func(c *Config) { c.FetchProxy.Listen = ":19999" },
		},
		{
			name: "reverse_proxy.listen",
			mut:  func(c *Config) { c.ReverseProxy.Listen = ":19998" },
		},
		{
			name: "reverse_proxy.upstream",
			mut:  func(c *Config) { c.ReverseProxy.Upstream = "http://other-upstream:9000" },
		},
		{
			name: "logging.include_allowed",
			mut:  func(c *Config) { c.Logging.IncludeAllowed = !c.Logging.IncludeAllowed },
		},
		{
			name: "license_key",
			mut:  func(c *Config) { c.LicenseKey = "test-token-value" },
		},
		{
			name: "mediation_envelope.signing_key_path",
			mut: func(c *Config) {
				c.MediationEnvelope.SigningKeyPath = "/etc/pipelock/envelope.key"
			},
		},
		{
			name: "mcp_tool_policy.quarantine_dir",
			mut: func(c *Config) {
				c.MCPToolPolicy.QuarantineDir = "/var/lib/pipelock/quarantine"
			},
		},
		{
			name: "flight_recorder.dir",
			mut:  func(c *Config) { c.FlightRecorder.Dir = "/var/lib/pipelock/fr" },
		},
		{
			name: "agents map (global view omits agents)",
			mut: func(c *Config) {
				c.Agents = map[string]AgentProfile{"test": {Mode: ModeStrict}}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := canonicalHashOf(t, tc.mut)
			if got != base {
				t.Errorf("%s changed canonical hash (noise field should not affect):\n  base = %s\n  got  = %s",
					tc.name, base, got)
			}
		})
	}
}

func TestCanonicalPolicyHash_MCPDataClassLabelsFoundationInert(t *testing.T) {
	t.Parallel()

	base := canonicalHashOf(t, nil)

	enabled := canonicalHashOf(t, func(c *Config) {
		c.MCPDataClassLabels.Enabled = true
		c.MCPDataClassLabels.UnknownClass = string(datalabel.DataClassSecret)
	})
	if enabled != base {
		t.Fatalf("CanonicalPolicyHash() changed when inert mcp_data_class_labels.enabled was set: got %s want %s", enabled, base)
	}

	nonDefaultRawValue := canonicalHashOf(t, func(c *Config) {
		c.MCPDataClassLabels.Enabled = true
		c.MCPDataClassLabels.UnknownClass = string(datalabel.DataClassPII)
	})
	if nonDefaultRawValue != base {
		t.Fatalf("CanonicalPolicyHash() changed when inert mcp_data_class_labels.unknown_class was set: got %s want %s", nonDefaultRawValue, base)
	}
}

func TestCanonicalPolicyHash_QueryEntropyParamExclusions(t *testing.T) {
	base := canonicalHashOf(t, nil)
	withEntry := canonicalHashOf(t, func(c *Config) {
		c.FetchProxy.Monitoring.QueryEntropyParamExclusions = []QueryEntropyParamExclusion{{
			Scheme:  "https",
			Host:    "api.vendor.example",
			Path:    "/v1/search/recent",
			Param:   "query",
			Reason:  "structured query",
			Owner:   "platform-security",
			Expires: temporaryExpiryDate(MaxQueryEntropyParamExclusionHorizon),
		}}
	})
	if withEntry == base {
		t.Fatal("query entropy param exclusion did not affect canonical policy hash")
	}

	metadataChanged := canonicalHashOf(t, func(c *Config) {
		c.FetchProxy.Monitoring.QueryEntropyParamExclusions = []QueryEntropyParamExclusion{{
			Scheme:  "https",
			Host:    "api.vendor.example",
			Path:    "/v1/search/recent",
			Param:   "query",
			Reason:  "renewed reason",
			Owner:   "security-operations",
			Expires: temporaryExpiryDate(MaxQueryEntropyParamExclusionHorizon),
		}}
	})
	if metadataChanged != withEntry {
		t.Fatalf("metadata changed canonical policy hash:\n  withEntry       = %s\n  metadataChanged = %s", withEntry, metadataChanged)
	}

	otherParam := canonicalHashOf(t, func(c *Config) {
		c.FetchProxy.Monitoring.QueryEntropyParamExclusions = []QueryEntropyParamExclusion{{
			Scheme: "https",
			Host:   "api.vendor.example",
			Path:   "/v1/search/recent",
			Param:  "filter",
		}}
	})
	if otherParam == withEntry {
		t.Fatal("changing query entropy param tuple did not affect canonical policy hash")
	}

	otherHost := canonicalHashOf(t, func(c *Config) {
		c.FetchProxy.Monitoring.QueryEntropyParamExclusions = []QueryEntropyParamExclusion{{
			Scheme: "https",
			Host:   "search.vendor.example",
			Path:   "/v1/search/recent",
			Param:  "query",
		}}
	})
	if otherHost == withEntry {
		t.Fatal("changing query entropy host tuple did not affect canonical policy hash")
	}

	otherPath := canonicalHashOf(t, func(c *Config) {
		c.FetchProxy.Monitoring.QueryEntropyParamExclusions = []QueryEntropyParamExclusion{{
			Scheme: "https",
			Host:   "api.vendor.example",
			Path:   "/v1/search/archive",
			Param:  "query",
		}}
	})
	if otherPath == withEntry {
		t.Fatal("changing query entropy path tuple did not affect canonical policy hash")
	}
}

func TestCanonicalPolicyHash_QueryEntropyParamExclusionsOrderIndependent(t *testing.T) {
	first := canonicalHashOf(t, func(c *Config) {
		c.FetchProxy.Monitoring.QueryEntropyParamExclusions = []QueryEntropyParamExclusion{
			{Scheme: "https", Host: "provider.example", Path: "/v1/items", Param: "filter"},
			{Scheme: "https", Host: "api.vendor.example", Path: "/v1/search/recent", Param: "query"},
		}
	})
	second := canonicalHashOf(t, func(c *Config) {
		c.FetchProxy.Monitoring.QueryEntropyParamExclusions = []QueryEntropyParamExclusion{
			{Scheme: "https", Host: "api.vendor.example", Path: "/v1/search/recent", Param: "query"},
			{Scheme: "https", Host: "provider.example", Path: "/v1/items", Param: "filter"},
		}
	})
	if first != second {
		t.Fatalf("query entropy param exclusion order changed canonical policy hash:\n  first  = %s\n  second = %s", first, second)
	}
}

// TestCanonicalPolicyHash_DefaultQuarantineDirTMPDIRInvariant proves the
// canonical hash does not move when the default mcp_tool_policy.quarantine_dir
// changes solely because TMPDIR differs. The default is filepath.Join(
// os.TempDir(), "pipelock-quarantine"), so without excluding it from the
// policy view the hash would depend on the ambient environment and the same
// policy would hash differently across machines. Not parallel: it mutates the
// process environment via t.Setenv.
func TestCanonicalPolicyHash_DefaultQuarantineDirTMPDIRInvariant(t *testing.T) {
	tmpA := t.TempDir()
	tmpB := t.TempDir()

	t.Setenv("TMPDIR", tmpA)
	cfgA := Defaults()
	hashA := cfgA.computeCanonicalPolicyHash()
	qDirA := cfgA.MCPToolPolicy.QuarantineDir

	t.Setenv("TMPDIR", tmpB)
	cfgB := Defaults()
	hashB := cfgB.computeCanonicalPolicyHash()
	qDirB := cfgB.MCPToolPolicy.QuarantineDir

	if qDirA == qDirB {
		t.Fatalf("test setup failed: quarantine dirs should differ across TMPDIR, both were %q", qDirA)
	}
	if hashA != hashB {
		t.Fatalf("CanonicalPolicyHash() changed with TMPDIR-derived quarantine_dir: %s != %s", hashA, hashB)
	}
}

func TestCanonicalPolicyHash_PolicyFieldsDoAffect(t *testing.T) {
	t.Parallel()

	base := canonicalHashOf(t, nil)

	cases := []struct {
		name string
		mut  func(*Config)
	}{
		{
			name: "mode changes",
			mut:  func(c *Config) { c.Mode = ModeStrict },
		},
		{
			name: "enforce flipped to false",
			mut: func(c *Config) {
				f := false
				c.Enforce = &f
			},
		},
		{
			name: "flight_recorder.require_receipts enabled",
			mut:  func(c *Config) { c.FlightRecorder.RequireReceipts = true },
		},
		{
			name: "mediation_envelope.sign enabled",
			mut: func(c *Config) {
				c.MediationEnvelope.Enabled = true
				c.MediationEnvelope.Sign = true
			},
		},
		{
			name: "mediation_envelope.key_id changed",
			mut: func(c *Config) {
				c.MediationEnvelope.Enabled = true
				c.MediationEnvelope.Sign = true
				c.MediationEnvelope.KeyID = testEnvelopeKeyIDV2
			},
		},
		{
			name: "mediation_envelope.signed_components changed",
			mut: func(c *Config) {
				c.MediationEnvelope.Enabled = true
				c.MediationEnvelope.Sign = true
				c.MediationEnvelope.SignedComponents = []string{"@method", "@authority"}
			},
		},
		{
			name: "redaction provider profile changed",
			mut: func(c *Config) {
				c.RequestBodyScanning.Enabled = true
				c.Redaction = redact.Config{
					Enabled:        true,
					DefaultProfile: "code",
					Profiles: map[string]redact.ProfileSpec{
						"code": {Classes: []string{string(redact.ClassAWSAccessKey)}},
					},
					Providers: map[string]redact.ProviderSpec{
						"custom": {
							HostPatterns: []string{"api.custom-llm.example"},
							PathPrefixes: []string{"/v1/messages"},
							Parser:       redact.ParserJSON,
						},
					},
					Limits: redact.DefaultLimits(),
				}
			},
		},
		{
			name: "redaction route-scoped non-json exception changed",
			mut: func(c *Config) {
				c.RequestBodyScanning.Enabled = true
				c.Redaction = redact.Config{
					Enabled:        true,
					DefaultProfile: "code",
					Profiles: map[string]redact.ProfileSpec{
						"code": {Classes: []string{string(redact.ClassAWSAccessKey)}},
					},
					AllowlistUnparseableRoutes: []redact.UnparseableRouteSpec{{
						Host:         "login.microsoftonline.com",
						Methods:      []string{"POST"},
						PathSuffixes: []string{"/oauth2/v2.0/token"},
						ContentTypes: []string{"application/x-www-form-urlencoded"},
					}},
					Limits: redact.DefaultLimits(),
				}
			},
		},
		{
			name: "request_body_scanning.disable_patterns changed",
			mut: func(c *Config) {
				c.RequestBodyScanning.DisablePatterns = []string{"Google API Key"}
			},
		},
		{
			name: "request_body_scanning.pattern_actions changed",
			mut: func(c *Config) {
				c.RequestBodyScanning.PatternActions = map[string]string{"Google API Key": ActionWarn}
			},
		},
		{
			// Transport timeouts are enforcement-relevant (DoS
			// exposure bound, tunnel lifetime) so they must flip ph.
			// Listen / Upstream addresses are separately excluded as
			// operational plumbing. See canonical.go:policySemanticView.
			name: "forward_proxy.idle_timeout",
			mut:  func(c *Config) { c.ForwardProxy.IdleTimeoutSeconds = 9999 },
		},
		{
			name: "fetch_proxy.monitoring.blocklist (actual policy)",
			mut:  func(c *Config) { c.FetchProxy.Monitoring.Blocklist = []string{"evil.example.com"} },
		},
		{
			name: "mcp_binary_integrity.signature_required",
			mut: func(c *Config) {
				c.MCPBinaryIntegrity.Enabled = true
				c.MCPBinaryIntegrity.ManifestPath = "/var/lib/pipelock/mcp-integrity.json"
				c.MCPBinaryIntegrity.Action = ActionBlock
				c.MCPBinaryIntegrity.RequireSignature = true
				c.MCPBinaryIntegrity.TrustedSigner = "release"
			},
		},
		{
			name: "forward_proxy.sni_verification disabled",
			mut: func(c *Config) {
				f := false
				c.ForwardProxy.SNIVerification = &f
			},
		},
		{
			name: "forward_proxy.sni_require_tls disabled",
			mut: func(c *Config) {
				f := false
				c.ForwardProxy.SNIRequireTLS = &f
			},
		},
		{
			// A request_policy discriminator predicate is policy: two
			// configs differing only by it must produce different ph, or
			// emitted receipts would not reflect the rail.
			name: "request_policy discriminator rule added",
			mut: func(c *Config) {
				c.RequestPolicy.Enabled = true
				c.RequestPolicy.Rules = []RequestPolicyRule{{
					Name:   "json-destructive",
					Action: ActionBlock,
					Route:  RequestPolicyRoute{Hosts: []string{"api.example.com"}},
					Discriminator: &RequestPolicyDiscriminator{
						Field:         "action",
						ValuePatterns: []string{"^delete"},
					},
				}}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := canonicalHashOf(t, tc.mut)
			if got == base {
				t.Errorf("%s did not change canonical hash (policy field should shift ph):\n  base = %s\n  got  = %s",
					tc.name, base, got)
			}
		})
	}
}

func TestCanonicalPolicyHash_ExactException(t *testing.T) {
	base := func(c *Config) {
		c.RequestPolicy.Enabled = true
		c.RequestPolicy.Rules = []RequestPolicyRule{{
			Name: "block-move", Action: ActionBlock,
			Route: RequestPolicyRoute{
				Hosts: []string{"api.service.example.com"}, Methods: []string{"POST"},
				PathPatterns: []string{`/items/.+/move$`},
			},
		}}
	}
	hash := func(except *RequestPolicyException) string {
		return canonicalHashOf(t, func(c *Config) {
			base(c)
			c.RequestPolicy.Rules[0].Except = except
		})
	}
	without := hash(nil)
	archive := hash(&RequestPolicyException{Field: "destinationId", Values: []string{"archive"}})
	if archive == without {
		t.Fatal("adding exact exception did not change canonical policy hash")
	}
	for _, tc := range []struct {
		name   string
		except *RequestPolicyException
	}{
		{"field", &RequestPolicyException{Field: "folderId", Values: []string{"archive"}}},
		{"value", &RequestPolicyException{Field: "destinationId", Values: []string{"other"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := hash(tc.except); got == archive {
				t.Fatal("changing exact exception did not change canonical policy hash")
			}
		})
	}
}

func TestCanonicalPolicyHash_AgentBestEffortAuthorizationIsInert(t *testing.T) {
	bestEffort := true
	first := canonicalHashOf(t, func(c *Config) {
		c.Agents = map[string]AgentProfile{
			"worker": {Sandbox: &AgentSandboxOverride{
				BestEffort:       &bestEffort,
				BestEffortReason: "container user namespaces disabled",
				BestEffortExpiry: "2026-09-09T12:00:00Z",
			}},
		}
	})
	second := canonicalHashOf(t, func(c *Config) {
		c.Agents = map[string]AgentProfile{
			"worker": {Sandbox: &AgentSandboxOverride{
				BestEffort:       &bestEffort,
				BestEffortReason: "runner image disables user namespaces",
				BestEffortExpiry: "2026-09-10T12:00:00Z",
			}},
		}
	})
	if first != second {
		t.Fatalf("agent best-effort authorization changed canonical policy hash:\n  first  = %s\n  second = %s", first, second)
	}
}

func TestCanonicalPolicyHash_RedactionProviderOrderCanonical(t *testing.T) {
	t.Parallel()

	first := canonicalHashOf(t, func(c *Config) {
		c.RequestBodyScanning.Enabled = true
		c.Redaction = canonicalProviderTestRedaction([]string{"b.example", "a.example"}, []string{"/v1/messages", "/v1/responses"})
	})
	second := canonicalHashOf(t, func(c *Config) {
		c.RequestBodyScanning.Enabled = true
		c.Redaction = canonicalProviderTestRedaction([]string{"a.example", "b.example"}, []string{"/v1/responses", "/v1/messages"})
	})
	if first != second {
		t.Fatalf("redaction provider host/path order should canonicalize:\nfirst:  %s\nsecond: %s", first, second)
	}
}

func TestCanonicalPolicyHash_RedactionUnparseableRouteOrderCanonical(t *testing.T) {
	t.Parallel()

	mkRedaction := func(routes []redact.UnparseableRouteSpec) redact.Config {
		return redact.Config{
			Enabled:        true,
			DefaultProfile: "code",
			Profiles: map[string]redact.ProfileSpec{
				"code": {Classes: []string{string(redact.ClassAWSAccessKey)}},
			},
			AllowlistUnparseable:       []string{"b.example", "a.example"},
			AllowlistUnparseableRoutes: routes,
			Limits:                     redact.DefaultLimits(),
		}
	}
	routeA := redact.UnparseableRouteSpec{
		Host:         "login.microsoftonline.com",
		Methods:      []string{"POST"},
		PathSuffixes: []string{"/oauth2/v2.0/token"},
		ContentTypes: []string{"application/x-www-form-urlencoded"},
	}
	routeB := redact.UnparseableRouteSpec{
		Host:         "graph.microsoft.com",
		Methods:      []string{"PUT"},
		PathPrefixes: []string{"/v1.0/drives/", "/v1.0/me/drive/"},
		PathSuffixes: []string{":/content"},
		ContentTypes: []string{"application/octet-stream", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
	}

	first := canonicalHashOf(t, func(c *Config) {
		c.RequestBodyScanning.Enabled = true
		c.Redaction = mkRedaction([]redact.UnparseableRouteSpec{routeA, routeB})
	})
	second := canonicalHashOf(t, func(c *Config) {
		c.RequestBodyScanning.Enabled = true
		routeBReordered := routeB
		routeBReordered.PathPrefixes = []string{"/v1.0/me/drive/", "/v1.0/drives/"}
		routeBReordered.ContentTypes = []string{"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "application/octet-stream"}
		c.Redaction = mkRedaction([]redact.UnparseableRouteSpec{routeBReordered, routeA})
	})
	if first != second {
		t.Fatalf("redaction unparseable route order should canonicalize:\nfirst:  %s\nsecond: %s", first, second)
	}
}

func TestCanonicalPolicyHash_DisabledRedactionProviderIsInert(t *testing.T) {
	t.Parallel()

	base := canonicalHashOf(t, nil)
	got := canonicalHashOf(t, func(c *Config) {
		c.Redaction.Providers = map[string]redact.ProviderSpec{
			"custom": {
				HostPatterns: []string{"api.custom-llm.example"},
				Parser:       redact.ParserJSON,
			},
		}
	})
	if got != base {
		t.Fatalf("disabled redaction provider profile changed canonical hash:\nbase: %s\ngot:  %s", base, got)
	}
}

func TestCanonicalPolicyHash_DisabledRedactionUnparseableRoutesAreInert(t *testing.T) {
	t.Parallel()

	base := canonicalHashOf(t, nil)
	got := canonicalHashOf(t, func(c *Config) {
		c.Redaction.AllowlistUnparseable = []string{"api.example.com"}
		c.Redaction.AllowlistUnparseableRoutes = []redact.UnparseableRouteSpec{{
			Host:         "login.microsoftonline.com",
			Methods:      []string{"POST"},
			PathSuffixes: []string{"/oauth2/v2.0/token"},
			ContentTypes: []string{"application/x-www-form-urlencoded"},
		}}
	})
	if got != base {
		t.Fatalf("disabled redaction unparseable allowlists changed canonical hash:\nbase: %s\ngot:  %s", base, got)
	}
}

func canonicalProviderTestRedaction(hosts, paths []string) redact.Config {
	return redact.Config{
		Enabled:        true,
		DefaultProfile: "code",
		Profiles: map[string]redact.ProfileSpec{
			"code": {Classes: []string{string(redact.ClassAWSAccessKey)}},
		},
		Providers: map[string]redact.ProviderSpec{
			"custom": {
				HostPatterns: hosts,
				PathPrefixes: paths,
				Parser:       redact.ParserJSON,
			},
		},
		Limits: redact.DefaultLimits(),
	}
}

func TestCanonicalPolicyHash_SetLikeSlicesSortedIntoCanonicalOrder(t *testing.T) {
	t.Parallel()

	a := canonicalHashOf(t, func(c *Config) {
		c.APIAllowlist = []string{"foo.example", "bar.example", "baz.example"}
	})
	b := canonicalHashOf(t, func(c *Config) {
		c.APIAllowlist = []string{"baz.example", "foo.example", "bar.example"}
	})
	if a != b {
		t.Errorf("api_allowlist order should not affect hash:\n  a = %s\n  b = %s", a, b)
	}

	// Internal (SSRF private-IP allowlist) is set-like too.
	a2 := canonicalHashOf(t, func(c *Config) {
		c.Internal = []string{"10.0.0.0/8", "192.168.0.0/16"}
	})
	b2 := canonicalHashOf(t, func(c *Config) {
		c.Internal = []string{"192.168.0.0/16", "10.0.0.0/8"}
	})
	if a2 != b2 {
		t.Errorf("internal allowlist order should not affect hash:\n  a = %s\n  b = %s", a2, b2)
	}
}

func TestCanonicalPolicyHash_HostSetsCanonicalized(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		lowercase func(*Config)
		uppercase func(*Config)
		duplicate func(*Config)
		trailing  func(*Config)
		different func(*Config)
	}{
		{
			name: "api allowlist",
			lowercase: func(c *Config) {
				c.APIAllowlist = []string{"api.vendor.example"}
			},
			uppercase: func(c *Config) {
				c.APIAllowlist = []string{"API.VENDOR.EXAMPLE"}
			},
			duplicate: func(c *Config) {
				c.APIAllowlist = []string{"api.vendor.example", "API.VENDOR.EXAMPLE"}
			},
			trailing: func(c *Config) {
				c.APIAllowlist = []string{"api.vendor.example."}
			},
			different: func(c *Config) {
				c.APIAllowlist = []string{"other.vendor.example"}
			},
		},
		{
			name: "trusted domains",
			lowercase: func(c *Config) {
				c.TrustedDomains = []string{"trusted.vendor.example"}
			},
			uppercase: func(c *Config) {
				c.TrustedDomains = []string{"TRUSTED.VENDOR.EXAMPLE"}
			},
			duplicate: func(c *Config) {
				c.TrustedDomains = []string{"trusted.vendor.example", "TRUSTED.VENDOR.EXAMPLE"}
			},
			trailing: func(c *Config) {
				c.TrustedDomains = []string{"trusted.vendor.example."}
			},
			different: func(c *Config) {
				c.TrustedDomains = []string{"other.vendor.example"}
			},
		},
		{
			name:      "response scanning exempt domains",
			lowercase: func(c *Config) { c.ResponseScanning.ExemptDomains = []string{"trusted.vendor.example"} },
			uppercase: func(c *Config) { c.ResponseScanning.ExemptDomains = []string{"TRUSTED.VENDOR.EXAMPLE"} },
			duplicate: func(c *Config) {
				c.ResponseScanning.ExemptDomains = []string{"trusted.vendor.example", "TRUSTED.VENDOR.EXAMPLE"}
			},
			trailing:  func(c *Config) { c.ResponseScanning.ExemptDomains = []string{"trusted.vendor.example."} },
			different: func(c *Config) { c.ResponseScanning.ExemptDomains = []string{"other.vendor.example"} },
		},
		{
			name: "response size exempt domains",
			lowercase: func(c *Config) {
				c.ResponseScanning.SizeExemptDomains = []string{"downloads.vendor.example"}
			},
			uppercase: func(c *Config) {
				c.ResponseScanning.SizeExemptDomains = []string{"DOWNLOADS.VENDOR.EXAMPLE"}
			},
			duplicate: func(c *Config) {
				c.ResponseScanning.SizeExemptDomains = []string{"downloads.vendor.example", "DOWNLOADS.VENDOR.EXAMPLE"}
			},
			trailing: func(c *Config) {
				c.ResponseScanning.SizeExemptDomains = []string{"downloads.vendor.example."}
			},
			different: func(c *Config) {
				c.ResponseScanning.SizeExemptDomains = []string{"other.vendor.example"}
			},
		},
		{
			name: "request body content entropy exclusions",
			lowercase: func(c *Config) {
				c.RequestBodyScanning.ContentEntropyExclusions = EntropyHostExclusions("uploads.vendor.example")
			},
			uppercase: func(c *Config) {
				c.RequestBodyScanning.ContentEntropyExclusions = EntropyHostExclusions("UPLOADS.VENDOR.EXAMPLE")
			},
			duplicate: func(c *Config) {
				c.RequestBodyScanning.ContentEntropyExclusions = EntropyHostExclusions("uploads.vendor.example", "UPLOADS.VENDOR.EXAMPLE")
			},
			trailing: func(c *Config) {
				c.RequestBodyScanning.ContentEntropyExclusions = EntropyHostExclusions("uploads.vendor.example.")
			},
			different: func(c *Config) {
				c.RequestBodyScanning.ContentEntropyExclusions = EntropyHostExclusions("other.vendor.example")
			},
		},
		{
			name: "request body trusted hosts",
			lowercase: func(c *Config) {
				c.RequestBodyScanning.TrustedHosts = []string{"api.vendor.example"}
			},
			uppercase: func(c *Config) {
				c.RequestBodyScanning.TrustedHosts = []string{"API.VENDOR.EXAMPLE"}
			},
			duplicate: func(c *Config) {
				c.RequestBodyScanning.TrustedHosts = []string{"api.vendor.example", "API.VENDOR.EXAMPLE"}
			},
			trailing: func(c *Config) {
				c.RequestBodyScanning.TrustedHosts = []string{"api.vendor.example."}
			},
			different: func(c *Config) {
				c.RequestBodyScanning.TrustedHosts = []string{"other.vendor.example"}
			},
		},
		{
			name: "websocket content entropy exclusions",
			lowercase: func(c *Config) {
				c.WebSocketProxy.ContentEntropyExclusions = EntropyHostExclusions("stream.vendor.example")
			},
			uppercase: func(c *Config) {
				c.WebSocketProxy.ContentEntropyExclusions = EntropyHostExclusions("STREAM.VENDOR.EXAMPLE")
			},
			duplicate: func(c *Config) {
				c.WebSocketProxy.ContentEntropyExclusions = EntropyHostExclusions("stream.vendor.example", "STREAM.VENDOR.EXAMPLE")
			},
			trailing: func(c *Config) {
				c.WebSocketProxy.ContentEntropyExclusions = EntropyHostExclusions("stream.vendor.example.")
			},
			different: func(c *Config) {
				c.WebSocketProxy.ContentEntropyExclusions = EntropyHostExclusions("other.vendor.example")
			},
		},
		{
			name: "fetch monitoring blocklist",
			lowercase: func(c *Config) {
				c.FetchProxy.Monitoring.Blocklist = []string{"blocked.vendor.example"}
			},
			uppercase: func(c *Config) {
				c.FetchProxy.Monitoring.Blocklist = []string{"BLOCKED.VENDOR.EXAMPLE"}
			},
			duplicate: func(c *Config) {
				c.FetchProxy.Monitoring.Blocklist = []string{"blocked.vendor.example", "BLOCKED.VENDOR.EXAMPLE"}
			},
			trailing: func(c *Config) {
				c.FetchProxy.Monitoring.Blocklist = []string{"blocked.vendor.example."}
			},
			different: func(c *Config) {
				c.FetchProxy.Monitoring.Blocklist = []string{"other.vendor.example"}
			},
		},
		{
			name: "fetch monitoring subdomain entropy exclusions",
			lowercase: func(c *Config) {
				c.FetchProxy.Monitoring.SubdomainEntropyExclusions = []string{"uploads.vendor.example"}
			},
			uppercase: func(c *Config) {
				c.FetchProxy.Monitoring.SubdomainEntropyExclusions = []string{"UPLOADS.VENDOR.EXAMPLE"}
			},
			duplicate: func(c *Config) {
				c.FetchProxy.Monitoring.SubdomainEntropyExclusions = []string{"uploads.vendor.example", "UPLOADS.VENDOR.EXAMPLE"}
			},
			trailing: func(c *Config) {
				c.FetchProxy.Monitoring.SubdomainEntropyExclusions = []string{"uploads.vendor.example."}
			},
			different: func(c *Config) { c.FetchProxy.Monitoring.SubdomainEntropyExclusions = []string{"other.vendor.example"} },
		},
		{
			name:      "fetch monitoring query entropy exclusions",
			lowercase: func(c *Config) { c.FetchProxy.Monitoring.QueryEntropyExclusions = []string{"query.vendor.example"} },
			uppercase: func(c *Config) { c.FetchProxy.Monitoring.QueryEntropyExclusions = []string{"QUERY.VENDOR.EXAMPLE"} },
			duplicate: func(c *Config) {
				c.FetchProxy.Monitoring.QueryEntropyExclusions = []string{"query.vendor.example", "QUERY.VENDOR.EXAMPLE"}
			},
			trailing:  func(c *Config) { c.FetchProxy.Monitoring.QueryEntropyExclusions = []string{"query.vendor.example."} },
			different: func(c *Config) { c.FetchProxy.Monitoring.QueryEntropyExclusions = []string{"other.vendor.example"} },
		},
		{
			name: "redaction unparseable allowlist",
			lowercase: func(c *Config) {
				c.Redaction.Enabled = true
				c.Redaction.AllowlistUnparseable = []string{"api.vendor.example"}
			},
			uppercase: func(c *Config) {
				c.Redaction.Enabled = true
				c.Redaction.AllowlistUnparseable = []string{"API.VENDOR.EXAMPLE"}
			},
			duplicate: func(c *Config) {
				c.Redaction.Enabled = true
				c.Redaction.AllowlistUnparseable = []string{"api.vendor.example", "API.VENDOR.EXAMPLE"}
			},
			trailing: func(c *Config) {
				c.Redaction.Enabled = true
				c.Redaction.AllowlistUnparseable = []string{"api.vendor.example."}
			},
			different: func(c *Config) {
				c.Redaction.Enabled = true
				c.Redaction.AllowlistUnparseable = []string{"other.vendor.example"}
			},
		},
		{
			name: "redaction provider host patterns",
			lowercase: func(c *Config) {
				c.Redaction = canonicalProviderTestRedaction([]string{"api.vendor.example"}, []string{"/v1"})
			},
			uppercase: func(c *Config) {
				c.Redaction = canonicalProviderTestRedaction([]string{"API.VENDOR.EXAMPLE"}, []string{"/v1"})
			},
			duplicate: func(c *Config) {
				c.Redaction = canonicalProviderTestRedaction([]string{"api.vendor.example", "API.VENDOR.EXAMPLE"}, []string{"/v1"})
			},
			trailing: func(c *Config) {
				c.Redaction = canonicalProviderTestRedaction([]string{"api.vendor.example."}, []string{"/v1"})
			},
			different: func(c *Config) {
				c.Redaction = canonicalProviderTestRedaction([]string{"other.vendor.example"}, []string{"/v1"})
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lowercase := canonicalHashOf(t, tt.lowercase)
			uppercase := canonicalHashOf(t, tt.uppercase)
			if lowercase != uppercase {
				t.Fatalf("case-only host configuration changed canonical hash:\n  lowercase = %s\n  uppercase = %s", lowercase, uppercase)
			}
			duplicate := canonicalHashOf(t, tt.duplicate)
			if lowercase != duplicate {
				t.Fatalf("duplicate host configuration changed canonical hash:\n  single = %s\n  duplicate = %s", lowercase, duplicate)
			}
			trailing := canonicalHashOf(t, tt.trailing)
			if lowercase != trailing {
				t.Fatalf("trailing-dot host configuration changed canonical hash:\n  bare = %s\n  trailing = %s", lowercase, trailing)
			}

			different := canonicalHashOf(t, tt.different)
			if lowercase == different {
				t.Fatalf("different host configuration did not change canonical hash:\n  same = %s", lowercase)
			}
		})
	}
}

func TestCanonicalPolicyHash_BehavioralSlicesPreserveOrder(t *testing.T) {
	t.Parallel()

	// DLP.Patterns is ordered - first-match-wins enforcement. Two
	// otherwise-identical configs with the same patterns in different
	// order MUST produce different canonical hashes, because they can
	// produce different enforcement decisions on the same input.
	a := canonicalHashOf(t, func(c *Config) {
		c.DLP.Patterns = []DLPPattern{
			{Name: "pat-a", Regex: "secret-[0-9]+"},
			{Name: "pat-b", Regex: "token-[a-z]+"},
		}
	})
	b := canonicalHashOf(t, func(c *Config) {
		c.DLP.Patterns = []DLPPattern{
			{Name: "pat-b", Regex: "token-[a-z]+"},
			{Name: "pat-a", Regex: "secret-[0-9]+"},
		}
	})
	if a == b {
		t.Errorf("DLP pattern order MUST affect canonical hash (first-match wins)\n  a = b = %s", a)
	}

	// MCPToolPolicy.Rules is first-match-wins too.
	a2 := canonicalHashOf(t, func(c *Config) {
		c.MCPToolPolicy.Rules = []ToolPolicyRule{
			{Name: "rule-a", ToolPattern: "^read_.*$", Action: ActionAllow},
			{Name: "rule-b", ToolPattern: "^write_.*$", Action: ActionBlock},
		}
	})
	b2 := canonicalHashOf(t, func(c *Config) {
		c.MCPToolPolicy.Rules = []ToolPolicyRule{
			{Name: "rule-b", ToolPattern: "^write_.*$", Action: ActionBlock},
			{Name: "rule-a", ToolPattern: "^read_.*$", Action: ActionAllow},
		}
	})
	if a2 == b2 {
		t.Errorf("MCP tool policy rule order MUST affect canonical hash (first-match wins)\n  a = b = %s", a2)
	}
}

func TestCanonicalPolicyHash_RawBytesInvariance(t *testing.T) {
	t.Parallel()

	// Two Config values with identical semantic shape but different
	// rawBytes (from different whitespace / comment styles) must hash
	// equally. rawBytes is an unexported field that json.Marshal skips,
	// so this is true by construction - test is a guard against someone
	// adding rawBytes to the canonical view by accident.
	a := canonicalHashOf(t, func(c *Config) {
		c.rawBytes = []byte("# a comment\nmode: balanced\n")
	})
	b := canonicalHashOf(t, func(c *Config) {
		c.rawBytes = []byte("mode:   balanced\n\n\n")
	})
	if a != b {
		t.Errorf("rawBytes must not affect canonical hash (whitespace / comments only):\n  a = %s\n  b = %s", a, b)
	}
}

func TestCanonicalPolicyHash_SortedCopyNilSafe(t *testing.T) {
	t.Parallel()

	// Nil in, nil out - documented so that an omitted-slice and an
	// empty-slice hash identically.
	if got := sortedCopy(nil); got != nil {
		t.Errorf("sortedCopy(nil) = %v, want nil", got)
	}
	if got := sortedCopy([]string{}); got != nil {
		t.Errorf("sortedCopy([]string{}) = %v, want nil (len-0 should normalise)", got)
	}

	got := sortedCopy([]string{"c", "a", "b"})
	want := []string{"a", "b", "c"}
	if len(got) != len(want) {
		t.Fatalf("sortedCopy len = %d, want %d", len(got), len(want))
	}
	for i := range got {
		if got[i] != want[i] {
			t.Errorf("sortedCopy[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}
