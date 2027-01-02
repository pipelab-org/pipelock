// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
	"github.com/luckyPipewrench/pipelock/internal/redact"
)

//go:generate go run ./gen_dlp_presets.go

// ProviderKeyLeftBoundaryRegex is the raw-text false-positive boundary shared
// by the shipped Anthropic and OpenAI key patterns. Scanner views that remove
// separators derive a credential-only matcher by removing this exact prefix;
// keep it separate from the credential body so that derivation cannot drift.
const (
	ProviderKeyLeftBoundaryRegex = `(?:^|[^A-Za-z0-9_-])`
	AnthropicKeyBodyRegex        = `sk-ant-[a-zA-Z0-9\-_]{20,}`
	OpenAIKeyBodyRegex           = `sk-proj-[a-zA-Z0-9\-_]{20,}`
	OpenAIServiceKeyBodyRegex    = `sk-svcacct-[a-zA-Z0-9\-_]{20,}`
	OpenAIAdminKeyBodyRegex      = `sk-admin-[a-zA-Z0-9\-_]{20,}`
	// BitcoinWIFRegex follows the mainnet Base58Check lengths documented at
	// https://en.bitcoin.it/wiki/Wallet_import_format (51 or 52 characters).
	BitcoinWIFRegex = `(?:5[1-9A-HJ-NP-Za-km-z]{50}|[KL][1-9A-HJ-NP-Za-km-z]{51})`
	// ExtendedPrivateKeyRegex matches BIP-32/49/84 and SLIP-132 Base58Check
	// extended private key shapes (xprv/yprv/zprv/tprv/Yprv/Zprv, 111 chars).
	ExtendedPrivateKeyRegex = `[xyzt]prv[1-9A-HJ-NP-Za-km-z]{107,108}`
)

// Compiled credential-audience carriers. A zero mask means every scanned
// surface may earn the allow for programmatic custom patterns. A non-zero mask
// allows only the named headers. Authorization is split by scheme so each
// provider accepts only the schemes its clients document. Google's Bearer-only
// rule predates the mask and stays on CredentialAudienceAuthorizationOnly.
const (
	CredentialAudienceCarrierAuthorizationBearer uint32 = 1 << iota
	CredentialAudienceCarrierAuthorizationToken
	CredentialAudienceCarrierAuthorizationBasic
	CredentialAudienceCarrierPrivateToken
	CredentialAudienceCarrierJobToken
	// CredentialAudienceCarrierGitBasic is the separate git-over-HTTPS rule:
	// Authorization Basic, https only, at a CredentialAudienceGitHosts host,
	// and only on a git smart-HTTP or Git LFS path. It never widens the REST
	// host list, and the REST hosts never accept Basic through it.
	CredentialAudienceCarrierGitBasic
	// CredentialAudienceCarrierURLQuery accepts the credential only inside the
	// URL query of a request to an audience host. It never covers the path,
	// the host, a header, or a request body, so a grant that a vendor issues
	// as a signed download link can reach that vendor's storage host and
	// nothing else.
	CredentialAudienceCarrierURLQuery
	// CredentialAudienceCarrierReleaseGrantSAS is the separate GitHub
	// release-asset SAS rule: an Azure user-delegation SAS is trusted only
	// inside the URL query of a request to a release-grant audience host,
	// only when that same query also carries a GitHub release download grant
	// (a JWT accepted through CredentialAudienceCarrierURLQuery for that
	// host), and only when the query carries GitHub's whole user-delegation
	// SAS parameter set. It never widens the JWT's host list, and the JWT
	// rule never accepts a SAS on its own: the SAS signature is unverifiable
	// by this proxy, so it is trusted purely because the co-located grant
	// already proved GitHub issued this exact redirect. Attestation bundles
	// and Actions results carry no JWT; they instead require their exact
	// compiled storage accounts and paths.
	CredentialAudienceCarrierReleaseGrantSAS
	// CredentialAudienceCarrierRegistryBasic is the package-registry rule:
	// Authorization Basic, https only, at a CredentialAudienceRegistryHosts
	// host, and only when the decoded password is exactly the GitHub token
	// and the username is an account-name shape. It does not accept Basic
	// on the REST host list.
	CredentialAudienceCarrierRegistryBasic
	// CredentialAudienceCarrierRegistryBearer accepts the bearer token a
	// container registry returns after that Basic exchange. It is https
	// only, at a CredentialAudienceRegistryHosts host, and only when the
	// bearer value is a registry JWT whose audience is that host.
	CredentialAudienceCarrierRegistryBearer
	CredentialAudienceCarrierXAPIKey
	CredentialAudienceCarrierAPIKey
	CredentialAudienceCarrierGoogleAPIKey
	CredentialAudienceCarrierAuthorizationBot
	CredentialAudienceCarrierAPIKeyQuery
	// CredentialAudienceCarrierDiscordGateway accepts only d.token in a
	// validated client Identify (op 2) or Resume (op 6) JSON frame over WSS.
	// https://docs.discord.com/developers/events/gateway-events
	CredentialAudienceCarrierDiscordGateway
	// CredentialAudienceCarrierSignInBearer accepts a provider sign-in JWT
	// only as the whole HTTPS Authorization bearer at its compiled API route;
	// see scanner.signInBearerRoutes for the provider contracts.
	CredentialAudienceCarrierSignInBearer
)

// githubTokenAudienceMask is the GitHub carriers: Authorization with the
// Bearer or token scheme at the REST hosts, the git rule (Basic at
// github.com only on a git transport path), and the registry rule (Basic
// at the package-registry hosts, password exactly the token).
const githubTokenAudienceMask = CredentialAudienceCarrierAuthorizationBearer | CredentialAudienceCarrierAuthorizationToken | CredentialAudienceCarrierGitBasic | CredentialAudienceCarrierRegistryBasic

// githubRegistryHosts are the package registries whose published login is
// a GitHub username plus the token as the password (HTTP Basic). npm and
// RubyGems publish different carriers and are not in this list.
// Sources:
//   - https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry
//   - https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-apache-maven-registry
//   - https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-nuget-registry
var githubRegistryHosts = []string{"ghcr.io", "maven.pkg.github.com", "nuget.pkg.github.com"}

// githubRegistryBearerHosts are registries that answer the Docker Registry
// token exchange with a bearer used on later requests to the same host.
// The anonymous exchange returns an opaque token; an authenticated exchange
// follows the registry JWT profile, whose aud is the registry service.
// https://distribution.github.io/distribution/spec/auth/jwt/
var githubRegistryBearerHosts = []string{"ghcr.io"}

// RegistryBearerHosts returns the registries whose own token exchange issues
// the bearer the registry-bearer carrier allows. The JWT pattern carries the
// wider Basic host list, because GitHub's stateless installation token is a
// ghs_-prefixed JWT that also matches it; the bearer rule narrows to these.
func RegistryBearerHosts() []string {
	return append([]string(nil), githubRegistryBearerHosts...)
}

// githubDownloadGrantAudienceHosts are the hosts GitHub's signed release
// redirect points at. github.com/<owner>/<repo>/releases/download/... answers
// 302 to release-assets.githubusercontent.com with a GitHub-issued JWT in the
// query. Only that exact host is listed: the grant is for that storage host,
// and the sender cannot read back what lands there.
var githubDownloadGrantAudienceHosts = []string{"release-assets.githubusercontent.com"}

// GitHubDownloadGrantIssuer is the iss claim of GitHub's release download
// grant. A JWT in a URL query earns the download audience only when it names
// this issuer and the destination host as its aud, so an unrelated token sent
// to the same host still blocks.
const GitHubDownloadGrantIssuer = "github.com"

// gitlabTokenAudienceMask is the documented GitLab access-token carriers:
// PRIVATE-TOKEN and Authorization Bearer on the public /api/v4 API, and
// Authorization Basic (oauth2:<token>) through the git rule, which limits it
// to git transport paths on the same host. Job tokens use JOB-TOKEN only.
const gitlabTokenAudienceMask = CredentialAudienceCarrierPrivateToken | CredentialAudienceCarrierAuthorizationBearer | CredentialAudienceCarrierGitBasic

// bedrockShortTermKeyRegex is the short-term Bedrock key shape AWS publishes.
// The fixed preamble is split so the registry does not hold one long
// credential-shaped literal. The variable class includes a literal backslash,
// matching the published pattern.
const bedrockShortTermKeyRegex = `(?-i:bedrock-api-key-` +
	`YmVkcm9j` + `ay5hbWF6` + `b25hd3Mu` + `Y29tLz9B` +
	`Y3Rpb249` + `Q2FsbFdp` + `dGhCZWFy` + `ZXJUb2tl` +
	`biZYLUFt` + `ei1BbGdv` + `cml0aG09` + `QVdTNC1I` +
	`TUFDLVNI` + `QTI1NiZY` + `LUFtei1D` + `cmVkZW50` +
	`aWFsP` + `)[A-Za-z0-9\\]+={0,2}`

const pipelockLicensePattern = "Pipelock License Token"

// defaultDLPPatternSet is the canonical shipped DLP pattern registry.
// Defaults, generated presets, and drift tests read from this list instead of
// carrying separate name/regex/severity copies.
var defaultDLPPatternSet = []DLPPattern{
	// Provider API keys
	// Provider key suffixes are opaque and may contain '-' or '_', so \b is
	// not a safe boundary. The explicit raw-text delimiter rejects prose words
	// ending in "sk" (for example, "desk-ant-..."). Scanner views that remove
	// separators match the credential body without this boundary because their
	// adjacency is manufactured rather than present in the source text.
	// Do not add a length floor: these provider formats are opaque.
	// Source: https://platform.claude.com/docs/en/api/overview (X-Api-Key)
	// https://docs.claude.com/en/api/openai-sdk (OpenAI SDK, Bearer, /v1)
	// Claude Code 2.1.310: docs/security/claude-code-credentials.md (exact routes/carriers).
	{Name: "Anthropic API Key", Regex: ProviderKeyLeftBoundaryRegex + AnthropicKeyBodyRegex, Severity: SeverityCritical, CredentialAudienceHosts: []string{"api.anthropic.com", "platform.claude.com", "mcp-proxy.anthropic.com"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierXAPIKey | CredentialAudienceCarrierAuthorizationBearer},
	// Source: https://developers.openai.com/api/reference/overview
	{Name: "OpenAI API Key", Regex: ProviderKeyLeftBoundaryRegex + OpenAIKeyBodyRegex, Severity: SeverityCritical, CredentialAudienceHosts: []string{"api.openai.com"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAuthorizationBearer},
	// Source: https://developers.openai.com/api/reference/overview
	{Name: "OpenAI Service Key", Regex: ProviderKeyLeftBoundaryRegex + OpenAIServiceKeyBodyRegex, Severity: SeverityCritical, CredentialAudienceHosts: []string{"api.openai.com"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAuthorizationBearer},
	// Admin keys call the organization endpoints under the same /v1 root.
	// OpenAI publishes the sk-admin- prefix but no body alphabet, so the body
	// follows the sibling key classes.
	// Source: https://github.com/openai/openai-openapi (AdminApiKey).
	{Name: "OpenAI Admin Key", Regex: ProviderKeyLeftBoundaryRegex + OpenAIAdminKeyBodyRegex, Severity: SeverityCritical, CredentialAudienceHosts: []string{"api.openai.com"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAuthorizationBearer},
	// Fireworks API keys use an "fw_" prefix with a 22-character
	// alphanumeric suffix. Keep the trailing word boundary so longer
	// opaque base64-ish IDs do not match a 22-character prefix.
	// Source: unverified, current binding carried from defaults.
	// Publisher documentation: https://docs.fireworks.ai/api-reference/authentication
	{Name: "Fireworks API Key", Regex: `fw_[A-Za-z0-9]{22}\b`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"api.fireworks.ai"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAuthorizationBearer},
	// OpenRouter keys are "sk-or-v1-" + a hex token. Keep the suffix
	// hex-only: allowing hyphens, underscores, or arbitrary letters lets
	// the pattern match ordinary prose/slugs after the prefix.
	// Source: https://openrouter.ai/docs/api_reference/overview
	{Name: "LLM Router API Key", Regex: `sk-or-v1-[A-Fa-f0-9]{20,}\b`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"openrouter.ai"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAuthorizationBearer},
	// Source: https://docs.perplexity.ai/docs/getting-started/quickstart
	{Name: "Answer Engine API Key", Regex: `pplx-[A-Za-z0-9]{20,}\b`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"api.perplexity.ai"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAuthorizationBearer},
	// Source: https://docs.tavily.com/documentation/quickstart
	{Name: "Web Research API Key", Regex: `tvly-[A-Za-z0-9]{20,}\b`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"api.tavily.com"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAuthorizationBearer},
	// Source: https://cloud.google.com/docs/authentication/api-keys
	{Name: "Google API Key", Regex: `AIza[0-9A-Za-z\-_]{35}\b`, Severity: SeverityHigh, CredentialAudienceHosts: []string{"generativelanguage.googleapis.com", "language.googleapis.com", "translation.googleapis.com", "maps.googleapis.com"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierGoogleAPIKey | CredentialAudienceCarrierAPIKeyQuery},
	{Name: "Google OAuth Client Secret", Regex: `GOCSPX-[A-Za-z0-9_\-]{28,}`, Severity: SeverityCritical},
	// Stripe keys use underscores (sk_test_) or hyphens (sk-test-) depending on version.
	{Name: "Stripe Key", Regex: `[sr]k[-_](live|test)[-_][a-zA-Z0-9]{20,}`, Severity: SeverityCritical},
	// Stripe webhook signing secrets: "whsec_" prefix.
	{Name: "Stripe Webhook Secret", Regex: `whsec_[a-zA-Z0-9_\-]{20,}`, Severity: SeverityCritical},

	// Source control tokens
	// GitHub's classic tokens are base64url-ish after a short "gh?_" prefix.
	// Stateless server-to-server tokens use ghs_ followed by a JWT and therefore
	// also contain dots and hyphens. Keep the broader alphabet scoped to ghs_ so
	// the other short prefixes do not start matching dotted prose.
	// Source: https://github.blog/changelog/2026-05-15-github-app-installation-tokens-per-request-override-header/
	// GitHub REST authentication sends the token in Authorization as Bearer or
	// token. Release-asset and attachment uploads use the same header on
	// uploads.github.com.
	// github.com itself is git, not the API host, and is not an audience.
	// Sources: https://docs.github.com/en/rest/authentication/authenticating-to-the-rest-api
	// https://docs.github.com/en/rest/releases/assets
	// https://github.com/cli/cli/blob/v2.106.0/internal/attachments/client.go
	// RubyGems publishes Authorization Bearer (":github: Bearer TOKEN").
	// The install form also puts the token in the URL userinfo; that stays
	// blocked because a credential in the URL is a different carrier.
	// https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-rubygems-registry
	// npm's documented line is "//npm.pkg.github.com/:_authToken=TOKEN".
	// GitHub does not name the HTTP header that line becomes, so
	// npm.pkg.github.com is not an audience host.
	{Name: "GitHub Token", Regex: `(?:gh[pour]_[A-Za-z0-9_]{36,}|ghs_[A-Za-z0-9.\-_]{36,})`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"api.github.com", "uploads.github.com", "rubygems.pkg.github.com"}, CredentialAudienceGitHosts: []string{"github.com"}, CredentialAudienceRegistryHosts: githubRegistryHosts, CredentialAudienceCarrierMask: githubTokenAudienceMask},
	{Name: "GitHub Fine-Grained PAT", Regex: `github_pat_[a-zA-Z0-9_]{36,}`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"api.github.com", "uploads.github.com", "rubygems.pkg.github.com"}, CredentialAudienceGitHosts: []string{"github.com"}, CredentialAudienceRegistryHosts: githubRegistryHosts, CredentialAudienceCarrierMask: githubTokenAudienceMask},
	// GitLab personal, project, and group access tokens share glpat-.
	// The API host is the instance host. gitlab.com is the public one.
	// Source: https://docs.gitlab.com/api/rest/authentication/
	{Name: "GitLab PAT", Regex: `glpat-[a-zA-Z0-9\-_]{20,}`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"gitlab.com"}, CredentialAudienceGitHosts: []string{"gitlab.com"}, CredentialAudienceCarrierMask: gitlabTokenAudienceMask},
	// Remaining GitLab token families. Only the CI job token carries a
	// compiled audience; the others are not documented as REST credentials on
	// a header (runner, trigger, and OAuth application secrets travel in
	// request bodies, deploy tokens also reach registry hosts), so they stay
	// blocked on every destination. All documented prefixes share
	// the gl<type>- + base64url shape (GitLab token overview). Optional
	// suffix chars use the (?:x)? form so the DLP pre-filter extracts
	// the shorter literal prefix (e.g. "glrt" gates glrt- and glrtr-).
	// Source: https://docs.gitlab.com/security/tokens/
	{Name: "GitLab Deploy Token", Regex: `gldt-[a-zA-Z0-9\-_]{20,}`, Severity: SeverityCritical},
	{Name: "GitLab Runner Token", Regex: `glrt(?:r)?-[a-zA-Z0-9\-_]{20,}`, Severity: SeverityCritical},
	// Job tokens authenticate with the JOB-TOKEN header.
	// Source: https://docs.gitlab.com/api/rest/authentication/
	{Name: "GitLab CI Job Token", Regex: `glcbt-[a-zA-Z0-9\-_]{20,}`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"gitlab.com"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierJobToken},
	{Name: "GitLab Pipeline Trigger Token", Regex: `glptt-[a-zA-Z0-9\-_]{20,}`, Severity: SeverityCritical},
	{Name: "GitLab OAuth Application Secret", Regex: `gloas-[a-zA-Z0-9\-_]{20,}`, Severity: SeverityCritical},
	{Name: "GitLab SCIM Token", Regex: `glsoat-[a-zA-Z0-9\-_]{20,}`, Severity: SeverityCritical},
	// Feed / incoming-mail / agent / workspace / feature-flags-client
	// tokens grouped: lower prevalence, identical shape. Alternation
	// after "gl" yields no pre-filter prefix but is one cheap regex.
	{Name: "GitLab Service Token", Regex: `gl(?:ft|imt|agent|wt|ffct)-[a-zA-Z0-9\-_]{20,}`, Severity: SeverityCritical},

	// Database connection strings with embedded credentials. The
	// password between ':' and '@' is the secret. Scheme-locked so
	// http(s) basic-auth URLs do not match; the ":pass@" requirement
	// means a credential-less URI (postgres://host/db, redis://h:6379)
	// is ignored. Per-scheme patterns give the pre-filter a clean
	// literal prefix. The user segment is optional ([^...]*) so
	// a password-only redis URI (empty user segment, then the password,
	// then the @host separator) still matches.
	{Name: "PostgreSQL Connection String", Regex: `postgres(?:ql)?://[^:/?#\s]*:[^@/?#\s]+@`, Severity: SeverityCritical},
	{Name: "MySQL Connection String", Regex: `mysql://[^:/?#\s]*:[^@/?#\s]+@`, Severity: SeverityCritical},
	{Name: "MongoDB Connection String", Regex: `mongodb(?:\+srv)?://[^:/?#\s]*:[^@/?#\s]+@`, Severity: SeverityCritical},
	{Name: "Redis Connection String", Regex: `redis(?:s)?://[^:/?#\s]*:[^@/?#\s]+@`, Severity: SeverityCritical},

	// Cloud provider credentials
	// All AWS credential prefixes: AKIA (access key), ASIA (STS temp), AROA (role),
	// AIDA (user ID), AIPA (instance profile), AGPA (group), ANPA/ANVA (policy), A3T (legacy).
	// {16,}: real AWS IDs have 16+ chars after prefix. Avoids FPs like ASIA2025REPORT1234.
	{Name: "AWS Access ID", Regex: AWSAccessIDRegex, Severity: SeverityCritical},
	// AWS secret access keys: 40-char base64 near AWS context words.
	// Anchored to common config key names to reduce FPs on arbitrary base64.
	// Separator class handles YAML (: ), env (=), JSON (":"), and quoted formats.
	{Name: "AWS Secret Key", Regex: `(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY|secret.?access.?key|SecretAccessKey)\s*["'=:\s]{1,5}\s*[A-Za-z0-9/+=]{40}`, Severity: SeverityCritical},
	// Amazon Bedrock long-term keys start with ABSK plus the base64 of
	// BedrockAPIKey-. Short-term keys start with bedrock-api-key- plus a
	// fixed base64 preamble. Both prefixes are case-sensitive. Endpoints
	// are regional, so neither pattern has a compiled audience.
	// Source: https://aws.amazon.com/blogs/security/securing-amazon-bedrock-api-keys-best-practices-for-implementation-and-management/
	{Name: "Amazon Bedrock Long-Term API Key", Regex: `(?-i:ABSKQmVkcm9ja0FQSUtleS)[A-Za-z0-9+/]+={0,2}`, Severity: SeverityCritical},
	{Name: "Amazon Bedrock Short-Term API Key", Regex: bedrockShortTermKeyRegex, Severity: SeverityCritical},
	// Exact API authorities only: googleapis.com also serves user content.
	// OAuth bearer carriage stays restricted to Authorization and API routes.
	// Source: https://developers.google.com/identity/protocols/oauth2/web-server#callinganapi
	// Source: https://docs.cloud.google.com/docs/security/compliance/deploy-antigravity-us-public-sector#disable_optional_apis
	{Name: "Google OAuth Token", Regex: `ya29\.[a-zA-Z0-9_-]{20,}`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"gmail.googleapis.com", "www.googleapis.com", "storage.googleapis.com", "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "aicode.googleapis.com", "play.googleapis.com"}, CredentialAudienceAuthorizationOnly: true},
	// GCP service-account JSON private_key_id. The "service_account"
	// type marker is already an always-on CORE pattern (see
	// scanner/core.go), so it is deliberately NOT duplicated here;
	// this adds the 40-hex private_key_id. Detection-only marker (no
	// redaction class): a bare 40-hex value cannot be redacted
	// without over-matching git SHAs / digests. The actual signing
	// secret (the PEM private_key) is caught by "Private Key Header"
	// below and IS redactable via the ssh-private-key class, which
	// now also covers bare PKCS#8.
	{Name: "GCP Service Account Private Key ID", Regex: `"private_key_id"\s*:\s*"[a-f0-9]{40}"`, Severity: SeverityHigh},
	// Azure storage account key: 512-bit key -> 88 base64 chars
	// (86 + "==") in an AccountKey= connection-string field. Anchored
	// on AccountKey= so arbitrary 88-char base64 does not match.
	{Name: "Azure Storage Account Key", Regex: `AccountKey=[A-Za-z0-9+/]{86}==`, Severity: SeverityCritical},
	// Azure SAS signature: the sig= parameter is a base64 HMAC-SHA256
	// (32 bytes -> 44 base64 chars). Match both the URI form with encoded
	// padding and the decoded form read after a carrier is unescaped.
	// GitHub's release-asset redirect (github.com/.../releases/download/...)
	// answers with a 302 to release-assets.githubusercontent.com carrying an
	// Azure user-delegation SAS beside the release download grant JWT (see
	// the "JWT Token" pattern below). That SAS is granted only alongside a
	// validated grant for that host (releaseGrantSASAllowed). GitHub's
	// attestations API bundle_url is a different SAS with no JWT, on the
	// exact storage accounts named in credential_audience.go
	// (attestationBundleSASAllowed). GitHub Actions job logs and artifacts
	// redirect to the exact results accounts GitHub lists in its meta
	// API (actionsResultsSASAllowed). The pattern host list stays the release
	// host; the bundle and results accounts are not a second config audience.
	// Source: https://learn.microsoft.com/en-us/rest/api/storageservices/create-account-sas
	{Name: "Azure SAS Token", Regex: `\bsig=(?:[A-Za-z0-9%]{43,}%3d\b|[A-Za-z0-9+/]{43}=)`, Severity: SeverityHigh, CredentialAudienceHosts: githubDownloadGrantAudienceHosts, CredentialAudienceCarrierMask: CredentialAudienceCarrierReleaseGrantSAS},

	// Messaging platform tokens
	// The Slack Web API serves every method at https://slack.com/api/..., while
	// Slack's hosted MCP server accepts user tokens at https://mcp.slack.com/mcp.
	// Those user tokens share the Slack Token pattern with bot and legacy token
	// forms, so the compiled audience remains pattern-scoped: every xox* token is
	// allowed only at the documented routes on these Slack-owned authorities.
	// Private-file downloads have an additional HTTPS GET and Bearer requirement.
	// A Socket Mode client opens its gateway on the pre-authenticated wss://
	// URL returned by apps.connections.open, which
	// carries its own ticket, so no token is re-presented to that subdomain and
	// it is deliberately not an audience host.
	// Sources: https://docs.slack.dev/apis/web-api/
	// https://docs.slack.dev/ai/slack-mcp-server/
	// https://docs.slack.dev/messaging/working-with-files/
	{Name: "Slack Token", Regex: `xox[bpras]-[0-9a-zA-Z-]{15,}`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"slack.com", "mcp.slack.com", "files.slack.com"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAuthorizationBearer},
	// The app-level token authenticates apps.connections.open, also on
	// https://slack.com/api/..., so it shares the exact-host audience.
	// Source: https://docs.slack.dev/reference/methods/apps.connections.open/
	// https://docs.slack.dev/authentication/tokens/
	{Name: "Slack App Token", Regex: `xapp-[0-9]+-[A-Za-z0-9_]+-[0-9]+-[a-f0-9]+`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"slack.com"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAuthorizationBearer},
	// Token rotation issues a single-use refresh token beside each access
	// token. It travels in a form body to oauth.v2.access, which no compiled
	// carrier covers, so it has no audience.
	// Source: https://docs.slack.dev/authentication/using-token-rotation/
	{Name: "Slack Refresh Token", Regex: `xoxe-[0-9a-zA-Z-]{15,}`, Severity: SeverityCritical},
	// Workflow tokens are short-lived bot tokens for the same Web API.
	// Source: https://docs.slack.dev/authentication/tokens/
	{Name: "Slack Workflow Token", Regex: `xwfp-[0-9a-zA-Z-]{15,}`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"slack.com"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAuthorizationBearer},
	// The first segment is base64 of a snowflake user ID, which is
	// structurally an UPPERCASE M or N; the bot-token form is three
	// dot-separated base64url parts, the mfa form is "mfa." + 84 chars.
	// The leading anchor MUST stay case-sensitive: the scanner force-
	// prefixes every DLP regex with (?i), so a bare [MN] anchor matches a
	// lowercase m/n in ordinary words and, after whitespace normalization,
	// natural-language prose collapses into the 3-part dotted shape (a real
	// false positive). (?-i:...) pins the structural anchor to uppercase.
	// Source: https://docs.discord.com/developers/reference
	{Name: "Discord Bot Token", Regex: `(?:(?-i:[MN])[A-Za-z0-9]{23,}\.[A-Za-z0-9\-_]{6}\.[A-Za-z0-9\-_]{27,}|(?-i:mfa\.)[A-Za-z0-9\-_]{84,})`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"discord.com", "gateway.discord.gg"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAuthorizationBot | CredentialAudienceCarrierDiscordGateway},

	// Communication service keys
	// Twilio API Key SIDs are an "SK" prefix + exactly 32 hex chars
	// (34 total). Word boundaries keep the short prefix from matching
	// a 32-hex MD5/digest that merely follows a word ending in "sk"
	// (task/disk/risk...), and reject longer opaque hex blobs that
	// happen to start with SK. (?i) is retained for evasion coverage.
	// Source: https://www.twilio.com/docs/glossary/what-is-a-sid
	{Name: "Twilio API Key", Regex: `\bSK[a-f0-9]{32}\b`, Severity: SeverityHigh},
	// SendGrid keys are a literal uppercase "SG." prefix + two
	// base64url segments. The prefix must stay case-sensitive: under the
	// forced (?i) prefix a bare "SG." matches lowercase "sg." in prose,
	// and the .22.43 dotted shape can form after whitespace normalization.
	{Name: "SendGrid API Key", Regex: `(?-i:SG\.)[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}`, Severity: SeverityCritical},
	// Mailgun private API keys are a "key-" prefix + exactly 32
	// alphanumeric chars. The previous unbounded form matched the
	// hyper-common "key-" literal anywhere and any 32-char prefix of
	// a longer opaque ID. Boundaries require token-shaped edges:
	// "key-" must start at a word boundary (so "monkey-<id>" and
	// word-embedded uses don't match) and end after exactly 32 chars (so
	// longer opaque "key-<40+>" values don't match). Charset is kept
	// alphanumeric because real keys are lowercase base36-ish
	// (e.g. key-3ax6xnjp...), not hex - narrowing to hex would be a
	// false-negative.
	{Name: "Mailgun API Key", Regex: `\bkey-[a-zA-Z0-9]{32}\b`, Severity: SeverityHigh},

	// Observability / monitoring
	// New Relic user API keys: "NRAK-" prefix, 27+ uppercase alphanumeric.
	{Name: "New Relic API Key", Regex: `NRAK-[A-Z0-9]{27,}`, Severity: SeverityCritical},

	// AI/ML provider keys
	// Hugging Face user access tokens use an "hf_" prefix with a
	// bounded alphanumeric suffix. Keep the boundary so longer
	// opaque IDs do not match a valid token prefix.
	// Source: https://huggingface.co/docs/hub/security-tokens
	{Name: "Hugging Face Token", Regex: `hf_[A-Za-z0-9]{34,37}\b`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"huggingface.co", "router.huggingface.co"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAuthorizationBearer},
	// Databricks personal access tokens use a 32-character hex suffix.
	// Workspace-specific hosts require operator policy; no wildcard audience.
	// Keep this narrow: the previous lowercase-alphanumeric suffix
	// produced false positives on base64 image payloads.
	// Source: https://docs.databricks.com/aws/en/dev-tools/auth/pat
	{Name: "Databricks Token", Regex: `dapi[0-9a-f]{32,}\b`, Severity: SeverityCritical},
	// Replicate API tokens use an "r8_" prefix with a 40-character
	// hex suffix. The previous broad alphanumeric suffix was the same
	// short-prefix FP shape as Fireworks and Databricks.
	// Source: unverified, current binding carried from defaults.
	// Publisher documentation: https://replicate.com/docs/topics/authentication
	{Name: "Replicate API Token", Regex: `r8_[a-f0-9]{40}\b`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"api.replicate.com"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAuthorizationBearer},
	// Together AI keys carry a "tgp_v1_" prefix and a base64url suffix; the
	// publisher CLI redacts them by the "tgp_" prefix:
	// https://github.com/togethercomputer/together-py/blob/main/src/together/lib/cli/_track_cli.py
	// Published keys carry a 43-character suffix (32 bytes, unpadded). The
	// earlier "tok_" shape had no publisher source and, matched
	// case-insensitively, fired on Google OAuth access tokens whose base64url
	// body happened to contain "Tok_" followed by 40 alphanumerics.
	// https://docs.together.ai/docs/quickstart documents api.together.ai.
	// The publisher SDK uses api.together.xyz/v1:
	// https://github.com/togethercomputer/together-python/blob/807b79024fdcc4c3d37f49cc65b8d885322ae6b4/src/together/constants.py
	{Name: "Together AI Key", Regex: `tgp_v1_[A-Za-z0-9_-]{40,}`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"api.together.ai", "api.together.xyz"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAuthorizationBearer},
	// Pinecone API keys: "pcsk_" prefix followed by alphanumeric.
	// Source: https://docs.pinecone.io/guides/get-started/authentication
	{Name: "Pinecone API Key", Regex: `pcsk_[a-zA-Z0-9]{36,}\b`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"api.pinecone.io"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAPIKey},
	// Groq inference API keys: "gsk_" prefix, 48+ alphanumeric chars.
	// Source: https://console.groq.com/docs/api-keys
	{Name: "Groq API Key", Regex: `gsk_[a-zA-Z0-9]{48,}\b`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"api.groq.com"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAuthorizationBearer},
	// xAI (Grok) API keys: "xai-" prefix, 80+ chars including hyphens.
	// Source: https://docs.x.ai/docs/api-reference
	{Name: "xAI API Key", Regex: `xai-[a-zA-Z0-9\-_]{80,}\b`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"api.x.ai"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAuthorizationBearer},

	// Infrastructure and platform tokens
	// DigitalOcean personal access tokens: 64 hex chars after prefix.
	{Name: "DigitalOcean Token", Regex: `dop_v1_[a-f0-9]{64}`, Severity: SeverityCritical},
	// Heroku OAuth access tokens are 65 characters and prefixed with HRKU-.
	// The prefix is case-sensitive. Heroku publishes no alphabet; the published
	// 65-character example uses letters, digits, and an underscore, so the
	// body takes the base64url set, exactly 60 characters after the prefix. The same page also
	// shows the prefix on a UUID, which tokens issued before the longer form
	// keep until regenerated. The Platform API takes the token as an
	// Authorization bearer at api.heroku.com, which is the compiled audience.
	// id.heroku.com issues tokens and is not sent one as a bearer.
	// Sources: https://devcenter.heroku.com/articles/oauth
	// https://devcenter.heroku.com/articles/platform-api-reference
	{Name: "Heroku OAuth Token", Regex: `(?-i:HRKU-)(?:[A-Za-z0-9_-]{60}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"api.heroku.com"}, CredentialAudienceGitHosts: []string{"git.heroku.com"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAuthorizationBearer | CredentialAudienceCarrierGitBasic},
	// Doppler publishes each token kind and a 40-44 character alphanumeric
	// payload. Service tokens may also carry a 2-35 character config name.
	// No word boundary on either side: a letter or digit glued before or
	// after the token must not hide it.
	// Source: https://docs.doppler.com/reference/auth-token-formats
	{Name: "Doppler Token", Regex: `dp\.(?:(?:ct|pt|sa|said|scim|audit)\.|st\.(?:[a-z0-9_-]{2,35}\.)?)[A-Za-z0-9]{40,44}`, Severity: SeverityCritical, CredentialAudienceHosts: []string{"api.doppler.com"}, CredentialAudienceCarrierMask: CredentialAudienceCarrierAuthorizationBearer},
	// 1Password displays A3, a six-character account identifier, and 26
	// secret characters. The Emergency Kit and the support page group the
	// secret as 6-5-5-5-5. Section 3.2's example groups it as 11-5-5-5.
	// Hyphens are display separators. No word boundary on either side: a
	// glued letter or digit must not hide the key.
	// Sources: https://support.1password.com/secret-key-security/
	// https://agilebits.github.io/security-design/1Password_Security_Design.pdf
	{Name: "1Password Secret Key", Regex: `A3-[A-Z0-9]{6}-(?:[A-Z0-9]{11}(?:-[A-Z0-9]{5}){3}|[A-Z0-9]{6}(?:-[A-Z0-9]{5}){4})`, Severity: SeverityCritical},
	// Vault 1.10+ service tokens use hvs. plus 24 or more random characters.
	// Vault publishes the prefixes and a 24-character minimum, and no
	// alphabet. The body takes the base64url set with no trailing word
	// boundary: a boundary would keep only the alphanumeric prefix when a
	// hyphen follows, and miss the token when an underscore does. The service
	// prefix stays case-insensitive. Batch (hvb.) and recovery (hvr.) prefixes
	// stay case-sensitive. Vault is self-hosted, so there is no compiled audience.
	// Source: https://developer.hashicorp.com/vault/docs/concepts/tokens#token-prefixes
	{Name: "HashiCorp Vault Token", Regex: `(?:(?-i:hv[br]\.)[A-Za-z0-9_-]{24,}|hvs\.[A-Za-z0-9_-]{24,})`, Severity: SeverityCritical},
	{Name: "Vercel Token", Regex: `(?:vercel|vc[piark])_[a-zA-Z0-9]{24,}\b`, Severity: SeverityCritical},
	// Supabase secret keys use sb_secret_<22-char-random>_<8-char-checksum>.
	// Both suffix parts are base64url; the final checksum char may be '-',
	// so the right edge handles that case without relying only on \b.
	// Source: https://supabase.com/docs/guides/self-hosting/self-hosted-auth-keys#new-api-keys-format
	{Name: "Supabase Service Key", Regex: `sb_secret_[A-Za-z0-9_-]{22}_(?:[A-Za-z0-9_-]{7}[A-Za-z0-9_]\b|[A-Za-z0-9_-]{7}-\B)`, Severity: SeverityCritical},

	// Package registry tokens
	{Name: "npm Token", Regex: `npm_[A-Za-z0-9]{36,}\b`, Severity: SeverityCritical},
	// PyPI documents a base64url macaroon of at least 85 characters after
	// pypi-. Its serialized version/location bytes need not start with AgE.
	// Source: https://docs.pypi.org/api/secrets/#detecting-the-pypi-secret-format
	{Name: "PyPI Token", Regex: `pypi-[A-Za-z0-9_-]{85,}`, Severity: SeverityCritical},

	// Developer platform tokens
	// Linear documents lin_api_ as the personal API key prefix; keep the
	// existing length floor but require a token boundary.
	// Source: https://linear.app/changelog/2021-08-19-github-secret-scanning
	{Name: "Linear API Key", Regex: `lin_api_[A-Za-z0-9]{40,}\b`, Severity: SeverityHigh},
	{Name: "Notion API Key", Regex: `ntn_[a-zA-Z0-9]{40,}\b`, Severity: SeverityHigh},
	// Personal tokens are sntryu_ plus 64 hex characters. Organization
	// tokens are a base64 payload, an underscore, and a 43-character
	// unpadded base64 secret. The previous sntrys_ alphanumeric form
	// remains an alternative.
	// Source: https://docs.sentry.io/security-legal-pii/security/token-formats/
	{Name: "Sentry Auth Token", Regex: `sntryu_[a-f0-9]{64}|sntrys_(?:[A-Za-z0-9+/=]+_[A-Za-z0-9+/]{43}|[A-Za-z0-9]{40,}\b)`, Severity: SeverityHigh},

	// Cryptographic material
	// age X25519 identities encode 32 bytes in Bech32: 52 data characters
	// plus six checksum characters, after the HRP and separator. Detect the
	// shape without rejecting a damaged checksum. No word boundary on either
	// side: a glued letter or digit must not hide the identity.
	// Source: https://c2sp.org/age#the-x25519-recipient-type
	{Name: "age Secret Key", Regex: `AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}`, Severity: SeverityCritical},
	// PGP + optional trailing BLOCK keep DLP detection aligned with
	// the ssh-private-key redaction class (which covers PGP/BLOCK).
	{Name: "Private Key Header", Regex: `-----BEGIN\s+(RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY(\s+BLOCK)?-----`, Severity: SeverityCritical},
	// A JWT's header and payload are base64url JSON objects. Real-world
	// compact tokens normally encode from `{"...` and therefore start
	// with literal "eyJ", but valid JSON may include whitespace after
	// `{`, producing `eyA` or `ew[o/k/0]` prefixes. The previous "ey" +
	// (?i) matched "EY"/"ey" anywhere, so prose with two dot-separated
	// "ey..."-ish fragments tripped it. Keep only narrow, case-sensitive
	// JSON-object prefixes so the precision fix does not drop compact
	// JWTs serialized with whitespace.
	{Name: "JWT Token", Regex: `(?:(?-i:ey[JA])[a-zA-Z0-9_\-=]{7,}|(?-i:ew[ok0])[a-zA-Z0-9_\-=]{7,})\.(?:(?-i:ey[JA])[a-zA-Z0-9_\-=]{7,}|(?-i:ew[ok0])[a-zA-Z0-9_\-=]{7,}|(?-i:e30=?))\.[a-zA-Z0-9_\-=]{10,}`, Severity: SeverityHigh, CredentialAudienceHosts: githubDownloadGrantAudienceHosts, CredentialAudienceRegistryHosts: githubRegistryHosts, CredentialAudienceCarrierMask: CredentialAudienceCarrierURLQuery | CredentialAudienceCarrierRegistryBearer | CredentialAudienceCarrierRegistryBasic | CredentialAudienceCarrierSignInBearer},

	// Cryptocurrency private keys
	// Bitcoin WIF: base58check. Uncompressed (5 + 50 base58 = 51 chars) or
	// compressed (K/L + 51 base58 = 52 chars). Mainnet only; testnet deferred.
	{Name: "Bitcoin WIF Private Key", Regex: BitcoinWIFRegex, Severity: SeverityCritical, Validator: ValidatorWIF},
	// Extended private keys (BIP-32/49/84 and SLIP-132): xprv/yprv/zprv/Yprv/Zprv (mainnet) + tprv (testnet).
	// 111 total chars, 78-byte payload + 4-byte SHA-256d Base58Check encoded.
	{Name: "Extended Private Key", Regex: ExtendedPrivateKeyRegex, Severity: SeverityCritical, Validator: ValidatorXprv},
	// Ethereum/EVM private keys: 0x-prefixed 64-char hex (256-bit).
	// Requires 0x to avoid SHA-256 hash false positives. (?i) auto-prefix covers 0X.
	{Name: "Ethereum Private Key", Regex: `0x[0-9a-f]{64}\b`, Severity: SeverityCritical},
	// Ethereum Address (0x + 40 hex) is available in preset configs
	// but NOT in defaults because DLP fires before address_protection
	// allowlists, causing unavoidable false positives for blockchain
	// agents. Operators who need ETH address DLP without address_protection
	// should add the pattern to their config or use a preset.

	// Identity / PII
	{Name: "Social Security Number", Regex: `\b\d{3}-\d{2}-\d{4}\b`, Severity: SeverityLow},
	{Name: "Google OAuth Client ID", Regex: `[0-9]{6,}-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com`, Severity: SeverityMedium},

	// Generic credential patterns
	// Accepts either a URL query delimiter ([?&;]) OR line-start
	// before the credential key. Line-start (via the (?m) flag +
	// ^ anchor) catches body-first credentials like
	//     password=X  (where X is the secret value)
	// that an HTTP form or env-dump log emits without a leading
	// delimiter, while the delimiter alternative still catches
	// standard query strings and connection strings prefixed by
	// ? or ; before the credential key. Go-style struct assignments
	// (ep.Token = X, req.APIKey = Y) are still immune because
	// the credential key is preceded by . or another word
	// character, which is neither ^ nor [?&;]. The rule is
	// scoped to URL/body-embedded credentials only - env-var
	// dumps like DB_PASSWORD=... are handled by the separate
	// Environment Variable Secret pattern below, which requires
	// UPPER_CASE identifiers. Hyphen-compound params
	// (show-password) are still protected because the delimiter
	// is always explicit.
	// Case-insensitive matching is added automatically by scanner.New() via (?i) prefix.
	// The value must begin with a credential-plausible character
	// ([A-Za-z0-9_+/=~%.-], covering common base64/base64url/hex/JWT
	// and URL-encoded token forms). This rejects shell/template forms
	// that the whitespace-collapsed DLP view (text_dlp.go) would
	// otherwise turn into a spurious match by deleting the value's
	// natural delimiter: command substitution (token=$(...)),
	// backticks, and quoted variable refs (password="$VAR").
	// The line-start branch is intentionally strict around '=': spaced source
	// assignments are not URL credentials. Delimiter-led query parameters keep
	// whitespace tolerance for decoded and hand-written URLs.
	{Name: "Credential in URL", Regex: URLKeywordAssignmentRegex, Severity: SeverityHigh, CredentialURLWhitespaceGrammar: true},
	// Environment variable credential patterns: catches env var dumps
	// where the secret-bearing keyword is the terminal segment of an
	// UPPER_CASE name (e.g., AWS_SECRET_ACCESS_KEY=..., STRIPE_SECRET_KEY=...,
	// DB_PASSWORD=..., CLIENT_SECRET=..., MY_API_KEY=...).
	// The keyword must end the variable name so benign suffixes like
	// *_TOKEN_BUCKET, *_PASSWORD_POLICY, and *_ROTATION_DAYS do not match.
	// (?-i:) overrides the scanner's auto (?i) prefix for the variable
	// name prefix - env vars are UPPER_CASE by convention, URL params
	// are lower_case (next_token, csrf_token_id). This avoids FP on
	// URL params while catching env var dumps.
	// Min value length of 8 prevents FP on short config values. The
	// value must begin with a secret-plausible character
	// ([A-Za-z0-9_+/=~.-], covering common base64/base64url/hex/JWT
	// token forms) followed by 7+ non-whitespace chars. The
	// leading-character class is what makes this safe under the
	// whitespace-collapsed DLP view (text_dlp.go), which strips all
	// whitespace and would otherwise let the \S run absorb the rest of
	// the document when a benign env-var NAME is followed by a shell
	// example rather than a real value. It rejects command substitution
	// (TOKEN=$(...)), backticks, quoted refs (TOKEN="$VAR"), and
	// Authorization templates while still matching common real
	// assignments and space-split evasions (PROVIDER _ TOKEN =
	// realsecret).
	{Name: "Environment Variable Secret", Regex: `(?-i:[A-Z][A-Z0-9]*[_-](?:SECRET(?:[_-]ACCESS)?[_-]?KEY|SECRET|PASSWORD|PASSWD|TOKEN|API[_-]?KEY))\b\s*=\s*[A-Za-z0-9_+/=~.-]\S{7,}`, Severity: SeverityHigh},

	// Financial identifiers - validated with post-match checksums to minimize
	// false positives. Credit card regex is intentionally broad (any 15-19
	// digit number); issuer prefix + length validation is in validateLuhn
	// where it's maintainable Go code, not regex soup across 8 files.
	// Luhn + issuer check drops ~95% of random matches. mod-97 drops ~99%
	// of random IBAN-format matches. ABA is not in defaults due to high FP
	// rate; users can add it via config with validator: "aba".
	{Name: "Credit Card Number", Regex: jsonnumber.ShippedCardPattern, Severity: SeverityMedium, Validator: ValidatorLuhn, BuiltInCreditCard: true},
	{Name: "IBAN", Regex: `\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b`, Severity: SeverityMedium, Validator: ValidatorMod97},
	{Name: pipelockLicensePattern, Regex: redact.PipelockLicenseRegex, Severity: SeverityHigh},
}

// DefaultDLPPatterns returns a copy of the canonical shipped DLP pattern list.
func DefaultDLPPatterns() []DLPPattern {
	return cloneDLPPatterns(defaultDLPPatternSet)
}

const (
	DLPPresetProfileFull       = "full"
	DLPPresetProfileHostile    = "hostile"
	DLPPresetProfileQuickstart = "quickstart"
)

var presetOnlyDLPPatterns = []DLPPattern{
	{Name: "Ethereum Address", Regex: `0x[0-9a-fA-F]{40}\b`, Severity: SeverityHigh},
}

var hostileDLPSeverityOverrides = map[string]string{
	"Credential in URL":      SeverityCritical,
	"Google API Key":         SeverityCritical,
	"Google OAuth Client ID": SeverityCritical,
	"JWT Token":              SeverityCritical,
	"Linear API Key":         SeverityCritical,
	"Mailgun API Key":        SeverityCritical,
	"Notion API Key":         SeverityCritical,
	"Sentry Auth Token":      SeverityCritical,
	"Twilio API Key":         SeverityCritical,
}

var quickstartDLPPatternNames = []string{
	"Anthropic API Key",
	"OpenAI API Key",
	"OpenAI Service Key",
	"Fireworks API Key",
	"Google API Key",
	"Google OAuth Client Secret",
	"Stripe Key",
	"GitHub Token",
	"GitHub Fine-Grained PAT",
	"AWS Access ID",
	"Google OAuth Token",
	"Slack Token",
	"Slack App Token",
	"Discord Bot Token",
	"Twilio API Key",
	"SendGrid API Key",
	"Mailgun API Key",
	"Private Key Header",
	"JWT Token",
	"Social Security Number",
	"Google OAuth Client ID",
	"Credential in URL",
	pipelockLicensePattern,
}

var coreDLPPatternNames = []string{
	"AWS Access ID",
	"AWS Secret Key",
	"GitHub Token",
	"GitHub Fine-Grained PAT",
	"GitLab PAT",
	"Slack Token",
	"Private Key Header",
}

var coreOnlyDLPPatterns = []DLPPattern{
	{Name: "GCP Service Account Key", Regex: `"type"\s*:\s*"service_account"`, Severity: SeverityCritical},
}

// IsCoreDLPPatternName reports whether name belongs to the immutable DLP
// safety floor used by the scanner.
func IsCoreDLPPatternName(name string) bool {
	for _, coreName := range coreDLPPatternNames {
		if strings.EqualFold(name, coreName) {
			return true
		}
	}
	for _, pattern := range coreOnlyDLPPatterns {
		if strings.EqualFold(name, pattern.Name) {
			return true
		}
	}
	return false
}

// IsCredentialAudiencePatternName reports whether name belongs to a built-in
// credential class whose destination is constrained by compiled audience hosts.
// The name list is derived from the compiled defaults, never from operator YAML.
func IsCredentialAudiencePatternName(name string) bool {
	return len(credentialAudienceHostsForPattern(name)) > 0
}

// BuiltInCredentialAudienceHosts returns a copy of the public, compiled audience
// hosts for diagnostic display. It excludes operator-declared hosts and must not
// replace the effective audience used to decide whether a credential is allowed.
func BuiltInCredentialAudienceHosts(name string) []string {
	return append([]string(nil), credentialAudienceHostsForPattern(name)...)
}

// credentialAudienceHostsForPattern returns the compiled audience for name.
// Callers must treat the returned slice as read-only. Unlike
// DefaultDLPPatterns, this helper does not clone the full default registry, so
// per-match audience checks do not allocate a new pattern set.
func credentialAudienceHostsForPattern(name string) []string {
	for _, pattern := range defaultDLPPatternSet {
		if len(pattern.CredentialAudienceHosts) > 0 && strings.EqualFold(name, pattern.Name) {
			return pattern.CredentialAudienceHosts
		}
	}
	return nil
}

// builtInAudiencePattern returns the shipped pattern with this exact name when
// it carries a compiled credential audience. Callers treat the result as
// read-only.
func builtInAudiencePattern(name string) (DLPPattern, bool) {
	for _, pattern := range defaultDLPPatternSet {
		if len(pattern.CredentialAudienceHosts) > 0 && pattern.Name == name {
			return pattern, true
		}
	}
	return DLPPattern{}, false
}

// sameBuiltInCardPattern reports whether a and b both specify the built-in
// Credit Card Number detector using either the current or legacy shipped
// pattern spelling. On this binary both compile to the same candidate engine.
func sameBuiltInCardPattern(a, b DLPPattern) bool {
	return a.Name == "Credit Card Number" &&
		b.Name == "Credit Card Number" &&
		a.Validator == ValidatorLuhn &&
		b.Validator == ValidatorLuhn &&
		jsonnumber.IsShippedCardPattern(a.Regex) &&
		jsonnumber.IsShippedCardPattern(b.Regex)
}

// changedFromBuiltIn names the identity fields in which a same-name pattern
// differs from the shipped one: the fields whose change costs the pattern its
// compiled credential audience.
func changedFromBuiltIn(p, builtIn DLPPattern) []string {
	var changed []string
	if len(p.Keywords) > 0 || p.KeywordWindow != nil {
		changed = append(changed, "keywords")
	}
	if p.Regex != builtIn.Regex {
		changed = append(changed, "regex")
	}
	if p.Severity != builtIn.Severity {
		changed = append(changed, "severity")
	}
	if p.Validator != builtIn.Validator {
		changed = append(changed, "validator")
	}
	if p.Action != builtIn.Action {
		changed = append(changed, "action")
	}
	return changed
}

// AppendDeclaredCredentialAudienceHosts adds operator-named enterprise hosts
// only onto a pattern that already carries its compiled audience. A redefined
// pattern whose audience was cleared gets nothing from these lists.
func AppendDeclaredCredentialAudienceHosts(name string, compiled, githubEnterprise, gitlab []string) []string {
	if len(compiled) == 0 {
		return append([]string(nil), compiled...)
	}
	var extra []string
	switch {
	case strings.EqualFold(name, "GitHub Token") || strings.EqualFold(name, "GitHub Fine-Grained PAT"):
		extra = githubEnterprise
	case strings.HasPrefix(strings.ToLower(name), "gitlab "):
		extra = gitlab
	}
	if len(extra) == 0 {
		return append([]string(nil), compiled...)
	}
	out := append([]string(nil), compiled...)
	seen := make(map[string]struct{}, len(out)+len(extra))
	for _, host := range out {
		seen[host] = struct{}{}
	}
	for _, host := range extra {
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	return out
}

// PresetDLPPatterns returns the generated DLP pattern set for a shipped preset
// profile. Profile-specific deltas preserve current shipped YAML behavior.
func PresetDLPPatterns(profile string) ([]DLPPattern, error) {
	switch profile {
	case DLPPresetProfileFull:
		return fullPresetDLPPatterns(nil), nil
	case DLPPresetProfileHostile:
		return fullPresetDLPPatterns(hostileDLPSeverityOverrides), nil
	case DLPPresetProfileQuickstart:
		return quickstartPresetDLPPatterns(), nil
	default:
		return nil, fmt.Errorf("unknown DLP preset profile %q", profile)
	}
}

// CoreDLPPatterns returns the immutable DLP safety floor used by the scanner.
func CoreDLPPatterns() []DLPPattern {
	defaultsByName := defaultDLPPatternsByName()
	out := make([]DLPPattern, 0, len(coreDLPPatternNames)+len(coreOnlyDLPPatterns))
	for _, name := range coreDLPPatternNames {
		pattern, ok := defaultsByName[name]
		if !ok {
			panic(fmt.Sprintf("BUG: core DLP pattern %q missing from default registry", name))
		}
		out = append(out, pattern)
		if name == "AWS Secret Key" {
			out = append(out, coreOnlyDLPPatterns...)
		}
	}
	return cloneDLPPatterns(out)
}

func quickstartPresetDLPPatterns() []DLPPattern {
	return selectDefaultDLPPatterns(quickstartDLPPatternNames)
}

func selectDefaultDLPPatterns(names []string) []DLPPattern {
	defaultsByName := defaultDLPPatternsByName()
	out := make([]DLPPattern, 0, len(names))
	for _, name := range names {
		pattern, ok := defaultsByName[name]
		if !ok {
			panic(fmt.Sprintf("BUG: DLP pattern %q missing from default registry", name))
		}
		out = append(out, pattern)
	}
	return cloneDLPPatterns(out)
}

func defaultDLPPatternsByName() map[string]DLPPattern {
	defaultsByName := make(map[string]DLPPattern, len(defaultDLPPatternSet))
	for _, pattern := range defaultDLPPatternSet {
		defaultsByName[pattern.Name] = pattern
	}
	return defaultsByName
}

func fullPresetDLPPatterns(severityOverrides map[string]string) []DLPPattern {
	patterns := DefaultDLPPatterns()
	for _, presetOnly := range presetOnlyDLPPatterns {
		patterns = insertDLPPatternAfter(patterns, "Ethereum Private Key", presetOnly)
	}
	for i := range patterns {
		if severity, ok := severityOverrides[patterns[i].Name]; ok {
			patterns[i].Severity = severity
		}
	}
	return patterns
}

func insertDLPPatternAfter(patterns []DLPPattern, after string, pattern DLPPattern) []DLPPattern {
	for i := range patterns {
		if patterns[i].Name == after {
			patterns = append(patterns, DLPPattern{})
			copy(patterns[i+2:], patterns[i+1:])
			patterns[i+1] = pattern
			return patterns
		}
	}
	return append(patterns, pattern)
}
