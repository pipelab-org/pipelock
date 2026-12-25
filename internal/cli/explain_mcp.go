// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/mcp/identity"
	"github.com/luckyPipewrench/pipelock/internal/mcp/jsonrpc"
	"github.com/luckyPipewrench/pipelock/internal/rules"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// mcpExplainReport is the structured form of an `explain mcp-response` verdict.
// Like explainReport, the remediation block is the load-bearing part: for an
// non-core MCP response block it names the exact per-server suppress entry that
// lifts the block without weakening any other server or scanner. Core floor
// blocks instead direct the operator to fix pattern precision.
type mcpExplainReport struct {
	ConfigFile  string                 `json:"config_file"`
	Mode        string                 `json:"mode"`
	Version     string                 `json:"version"`
	ServerName  string                 `json:"server_name,omitempty"`
	Target      string                 `json:"target,omitempty"`
	TrustClass  string                 `json:"trust_class,omitempty"`
	Allowed     bool                   `json:"allowed"`
	Scanned     []string               `json:"scanned,omitempty"`
	Scanner     string                 `json:"scanner,omitempty"`
	Action      string                 `json:"action,omitempty"`
	Patterns    []string               `json:"patterns,omitempty"`
	Notes       []string               `json:"notes,omitempty"`
	Remediation *mcpExplainRemediation `json:"remediation,omitempty"`
	Identity    *mcpExplainIdentity    `json:"identity,omitempty"`
	Error       string                 `json:"error,omitempty"`
}

// mcpExplainIdentity is the identity `pipelock mcp proxy` would resolve for the
// supplied upstream. Name is the registered or operator-supplied server name;
// Refusal is set instead when the launch would not start.
type mcpExplainIdentity struct {
	Name        string `json:"name,omitempty"`
	Source      string `json:"source,omitempty"`
	Revision    string `json:"revision,omitempty"`
	BindingMode string `json:"binding_mode,omitempty"`
	Refusal     string `json:"refusal,omitempty"`
}

// explainSessionPlaceholder stands in for a registered session header's value:
// explain never reads credentials, so it satisfies the resolver's shape check
// without evaluating the real value.
const explainSessionPlaceholder = "Bearer explain-placeholder"

// resolveExplainIdentity resolves the identity a launch against upstream would
// get, and returns the name that arms trust, action and suppress lookups. With
// no upstream the name is used as supplied, except that a name registered as a
// verified local service is refused because only its upstream proves it.
func resolveExplainIdentity(cfg *config.Config, serverName, upstream string) (*mcpExplainIdentity, string, error) {
	if upstream == "" {
		if serverName != "" {
			// The same rule identity.Resolve applies, so explain never reports a
			// suppress target for a label no proxy launch would accept.
			if err := config.ValidateMCPServerName(serverName, "--server-name"); err != nil {
				return nil, "", err
			}
		}
		if _, _, registered := config.FindMCPIdentity(cfg.MCPIdentities, serverName); registered && serverName != "" {
			return nil, "", fmt.Errorf("server name %q is registered as a verified local service; pass --upstream with the URL the proxy is launched against so explain resolves it as the proxy would", serverName)
		}
		return nil, serverName, nil
	}
	u, err := url.Parse(upstream)
	if err != nil || u.Host == "" {
		return nil, "", fmt.Errorf("--upstream must be an absolute http, https, ws or wss URL")
	}
	t := identity.Transport{Kind: identity.KindHTTP, UpstreamURL: upstream}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	case "ws", "wss":
		t.Kind = identity.KindWS
	default:
		return nil, "", fmt.Errorf("--upstream must be an absolute http, https, ws or wss URL")
	}
	if idx, ok := identity.DeclaresSessionHeader(cfg, t); ok {
		sh := cfg.MCPIdentities[idx].VerifiedLocalService.SessionHeader
		t.Headers = []identity.Header{{Name: sh.Name, Value: explainSessionPlaceholder, Source: identity.HeaderSourceCarrier, Carrier: sh.Carrier}}
	}
	res, err := identity.Resolve(cfg, serverName, t)
	if err != nil {
		return &mcpExplainIdentity{Refusal: err.Error()}, "", err
	}
	return &mcpExplainIdentity{Name: res.Name, Source: res.Source, Revision: res.Revision, BindingMode: res.BindingMode}, res.ArmingName, nil
}

// mcpExplainRemediation names the narrowest verified change for an MCP response
// block: a per-server suppress entry. SuppressEntries is the exact YAML the
// operator adds; Caution states what suppressing allows through for that server.
type mcpExplainRemediation struct {
	// SuppressEntries lists one suppress entry per blocking pattern, already
	// scoped to this server's response target.
	SuppressEntries []config.SuppressEntry `json:"suppress_entries"`
	// RequiresServerName is true when the proxy must be launched with
	// --server-name for the suppress target to take effect.
	RequiresServerName bool `json:"requires_server_name,omitempty"`
	// Caution explains the security tradeoff of suppressing a response pattern.
	Caution string `json:"caution"`
}

// explainMCPResponseScanner is the scanner-surface label reported for MCP
// response-injection blocks. Kept distinct from the URL scanner labels so the
// JSON consumer can tell the surfaces apart.
const explainMCPResponseScanner = "mcp_response_scanning"

// explainA2AScanner identifies findings returned by the A2A response
// dispatcher. It is the configured A2A policy surface, not a response-scanning
// suppress target.
const explainA2AScanner = "a2a_scanning"

func explainMCPResponseCmd() *cobra.Command {
	var configFile string
	var serverName string
	var upstream string
	var a2aMethod string
	var a2aOrigin string
	var jsonOutput bool

	cmd := &cobra.Command{
		Use:   "mcp-response",
		Short: "Explain an MCP response block and its narrowest remediation",
		Long: `Read a single JSON-RPC 2.0 MCP response from stdin, scan it for prompt
injection and inbound credential DLP exactly as the MCP response scanner would, and
explain any block - naming the exact suppress entry that lifts a non-core injection
finding for one server without weakening any other server or scanner. Core floor
findings cannot be suppressed and require a pattern precision fix. Inbound DLP
findings have no suppression remediation at all: a DLP block is resolved by removing
the credential from the response or tightening the pattern, never by adding a
suppress entry.

Unlike URL DLP, MCP response scanning consults the top-level suppress: list
scoped by a per-server target ("mcp://<server-name>/response"). The remediation
names that target, which only takes effect when the proxy is launched with
--server-name or against an upstream that matches a registered verified local
service (mcp_identities). Pass --upstream with the URL the proxy is launched
against to resolve the identity exactly as "mcp proxy" would; explain never
reads credentials and performs no verification. Suppressing a response pattern lets that pattern's content
through for THAT server's responses only; scope it to a first-party server you
control.

To evaluate A2A response policy, supply both --a2a-method and --a2a-origin
from the matching request. These checks use a2a_scanning and do not consult
response_scanning suppress entries. Incomplete context is an error. Without
both flags, the report covers generic MCP scanning only. A one-shot report
cannot evaluate Agent Card drift against a previous baseline.

explain mcp-response performs no network access.

Examples:
  echo '{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"..."}]}}' | pipelock explain mcp-response --server-name code-assistant
  pipelock explain mcp-response --config pipelock.yaml --server-name code-assistant < response.json`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, cfgLabel, err := explainLoadConfig(configFile)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			resolved, armingName, err := resolveExplainIdentity(cfg, serverName, upstream)
			if err != nil {
				if resolved != nil {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Identity: REFUSED\nReason:   %s\n", resolved.Refusal)
				}
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			line, err := io.ReadAll(cmd.InOrStdin())
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("read MCP response from stdin: %w", err))
			}
			report, err := buildMCPExplainReportWithA2AContext(cfg, cfgLabel, armingName, line, mcpExplainA2AContext{
				Method: a2aMethod,
				Origin: a2aOrigin,
			})
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			report.Identity = resolved
			if jsonOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				if err := enc.Encode(report); err != nil {
					return fmt.Errorf("encode mcp explain report JSON: %w", err)
				}
			} else {
				printMCPExplainReport(cmd.OutOrStdout(), report)
			}
			// A parse error is an input problem (exit 2); a block is a security
			// verdict (exit 3); clean is success.
			if report.Error != "" {
				return cliutil.ExitCodeError(cliutil.ExitConfig, errMCPExplainParse)
			}
			if !report.Allowed {
				// A blocked MCP response is not a blocked URL. main prints this
				// sentinel on stderr, so reusing errExplainBlocked told an
				// operator diagnosing a response body that a url was blocked.
				return cliutil.ExitCodeError(cliutil.ExitSecurity, errExplainResponseBlocked)
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "", "config file path (default: built-in defaults)")
	cmd.Flags().StringVar(&serverName, "server-name", "", "operator label for the server, used for the suggested suppress target (mcp://<name>/response); a registered verified local service is identified by --upstream, not by this label")
	cmd.Flags().StringVar(&upstream, "upstream", "", "upstream URL the proxy is launched against; resolves the identity (registered verified local service, explicit label or unnamed) exactly as `mcp proxy` would")
	cmd.Flags().StringVar(&a2aMethod, "a2a-method", "", "A2A request method paired with this response")
	cmd.Flags().StringVar(&a2aOrigin, "a2a-origin", "", "A2A request URL or origin paired with this response")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "output report as JSON")

	return cmd
}

// errMCPExplainParse is returned when the supplied response is not a valid
// JSON-RPC line. It carries the config exit code (input error, not a block).
var errMCPExplainParse = fmt.Errorf("invalid MCP response")

// mcpResponseTarget mirrors mcp.MCPProxyOpts.responseTarget: the suppress
// target for a server's MCP responses, or "" when no server name is given.
func mcpResponseTarget(serverName string) string {
	if serverName == "" {
		return ""
	}
	return "mcp://" + serverName + "/response"
}

// mcpResponseTargetDisplay is the suppress target shown to the operator and
// used in the suggested suppress entries. With no --server-name it returns the
// placeholder mcp://<server-name>/response so the report's Target field and the
// remediation entries stay consistent and the operator sees the exact shape to
// produce.
func mcpResponseTargetDisplay(serverName string) string {
	if t := mcpResponseTarget(serverName); t != "" {
		return t
	}
	return "mcp://<server-name>/response"
}

// mcpExplainA2AContext is the request evidence needed to reproduce the live
// A2A response dispatcher for one response. It is deliberately optional:
// stdin contains only a response, and without its paired request explain must
// retain generic MCP dispatch rather than infer a protocol from loose shapes.
type mcpExplainA2AContext struct {
	Method string
	Origin string
}

// complete validates optional request evidence as a pair. A response alone is
// a valid generic MCP explanation, but a partly supplied A2A request must not
// quietly downgrade to a generic verdict.
func (c mcpExplainA2AContext) complete() (bool, error) {
	if c.Method == "" && c.Origin == "" {
		return false, nil
	}
	if c.Method == "" {
		return false, fmt.Errorf("--a2a-method is required when --a2a-origin is set")
	}
	if c.Origin == "" {
		return false, fmt.Errorf("--a2a-origin is required when --a2a-method is set")
	}
	if !mcp.IsA2AMethod(c.Method) {
		return false, fmt.Errorf("--a2a-method must name a supported A2A method")
	}
	if mcp.CardOriginFromURL(c.Origin) == "" {
		return false, fmt.Errorf("--a2a-origin must be an absolute http or https URL or origin")
	}
	return true, nil
}

func buildMCPExplainReportWithA2AContext(cfg *config.Config, cfgLabel, serverName string, line []byte, a2aContext mcpExplainA2AContext) (mcpExplainReport, error) {
	a2aRequested, err := a2aContext.complete()
	if err != nil {
		return mcpExplainReport{}, err
	}
	if a2aRequested && bytes.HasPrefix(bytes.TrimSpace(line), []byte("[")) {
		return mcpExplainReport{}, fmt.Errorf("A2A request context requires one JSON-RPC response, not a batch; explain each response with its matching request")
	}
	report := mcpExplainReport{
		ConfigFile: cfgLabel,
		Mode:       cfg.Mode,
		Version:    cliutil.Version,
		ServerName: serverName,
		Target:     mcpResponseTargetDisplay(serverName),
		Scanned:    []string{jsonrpc.ScanScopeResponseDLP},
	}

	// Merge installed rule bundles exactly as the runtime scanner would so
	// bundle response patterns are reflected. Surface load errors as notes.
	bundleResult := rules.MergeIntoConfig(cfg, cliutil.Version)
	for _, e := range bundleResult.Errors {
		report.Notes = append(report.Notes, fmt.Sprintf("rule bundle %s skipped: %s", e.Name, e.Reason))
	}
	for _, w := range bundleResult.Warnings {
		report.Notes = append(report.Notes, "rule bundle warning: "+w)
	}

	if cfg.PromptInjectionMode() == config.ActionAllow {
		report.Notes = append(report.Notes, explainNoWordingRuleNote)
	} else {
		report.Scanned = []string{jsonrpc.ScanScopeResponseInjection, jsonrpc.ScanScopeResponseDLP}
	}

	// MCP response scanning does not touch DNS; disabling the SSRF layer keeps
	// scanner construction self-contained and avoids resolution.
	cfg.Internal = nil
	sc, err := scanner.New(cfg)
	if err != nil {
		return report, fmt.Errorf("create scanner: %w", err)
	}
	defer sc.Close()
	if notice := cfg.PromptInjectionNotice(); notice != "" {
		report.Notes = append(report.Notes, notice)
	}

	trust := config.ResponseTrustUntrusted
	if configuredTrust, ok := cfg.MCPResponseTrustForServer(serverName); ok {
		trust = configuredTrust
	}
	action := cfg.MCPResponseActionForServer(serverName)
	report.TrustClass = trust
	for _, diagnostic := range cfg.MCPTaintDiagnostics() {
		report.Notes = append(report.Notes, diagnostic.Field+": "+diagnostic.Message)
	}
	for _, w := range cfg.LegacyAskWarnings() {
		report.Notes = append(report.Notes, w.Field+": "+w.Message)
	}
	report.Notes = append(report.Notes, "This one-shot response explanation has no live recorder or caller history; it cannot decide whether a later action will be refused by taint policy.")

	// Scan with NO suppression so explain reports what WOULD be detected; the
	// remediation then names the suppress entry that lifts a blocking untrusted
	// finding. The generic path retains ScanResponseDispatch because tools/list
	// responses have distinct scanning and suppression behavior. The live proxy
	// can select its A2A dispatcher only after correlating a request; use it here
	// only when the operator supplies the same method and origin evidence.
	scanOpts := mcp.ResponseScanOptions{
		Target:         mcpResponseTarget(serverName),
		ActionOverride: action,
		TrustClass:     trust,
	}
	var verdict jsonrpc.ScanVerdict
	a2aActive := a2aRequested && cfg.A2AScanning.Enabled
	if a2aRequested {
		verdict = mcp.ScanResponseA2A(line, sc, &mcp.A2AResponseOpts{
			Cfg:      &cfg.A2AScanning,
			CardKey:  mcp.CardCacheKeyFromRequest(a2aContext.Origin, ""),
			Method:   a2aContext.Method,
			ScanOpts: scanOpts,
		})
		if a2aActive {
			// The dispatcher does not expose which individual A2A checks ran.
			// In particular, signature-only card policy need not scan content.
			report.Scanned = nil
			report.Notes = append(report.Notes,
				"A2A response policy used the supplied request method and origin. The dispatcher does not report individual check coverage, so the scanned list is omitted rather than claiming generic injection or DLP coverage.",
				"This one-shot explanation has no prior Agent Card baseline, so it does not evaluate stateful card drift.")
		} else {
			report.Notes = append(report.Notes, "A2A request context was supplied, but a2a_scanning is disabled by this configuration; the runtime A2A dispatcher used its generic fallback.")
		}
	} else {
		verdict = mcp.ScanResponseDispatch(line, sc, cfg.MCPToolScanning.Enabled, scanOpts)
		if cfg.MCPToolScanning.Enabled && responseIsToolsList(line) {
			report.Notes = append(report.Notes, "This is a tools/list response. The runtime tool scanner checks tool definitions (mcp_tool_scanning), which this one-shot explanation does not run, so a clean result covers only the other response fields. Tool description, parameter-name and tool-name wording rules follow prompt_injection_detection.")
		}
		report.Notes = append(report.Notes, "A2A request context was not supplied; generic MCP response scanning was used, so this result does not evaluate A2A-specific response or Agent Card signature policy.")
	}

	if verdict.Error != "" {
		// Nothing finished, so no check is listed.
		report.Scanned = nil
		report.Error = verdict.Error
		return report, nil
	}
	if verdict.Clean {
		report.Allowed = true
		return report, nil
	}

	if a2aActive {
		report.Scanner = explainA2AScanner
	} else {
		report.Scanner = explainMCPResponseScanner
	}
	report.Action = effectiveMCPExplainAction(verdict)
	if kinds := mcp.ResponseTaintFindingKinds(verdict); len(kinds) > 0 {
		report.Notes = append(report.Notes, "Response finding kinds: "+session.DescribeFindingKinds(kinds)+".")
		if session.OnlyWordingFindings(kinds) {
			report.Notes = append(report.Notes, explainWordingTaintWarning)
		}
	}
	report.Patterns = dedupeMCPResponsePatternNames(verdict.Matches, verdict.DLPMatches, verdict.ToolFindings)
	if views := scanner.TextDLPMatchViews(verdict.DLPMatches); len(views) > 0 {
		report.Notes = append(report.Notes, "DLP match views: "+strings.Join(views, ", ")+".")
	}
	report.Allowed = report.Action == config.ActionWarn
	if limit := firstInspectionLimitPattern(verdict.DLPMatches); limit != "" {
		report.Notes = append(report.Notes, scanner.OperatorHintForPatterns(scanner.ScannerBodyDLP, []string{limit}))
	} else if a2aActive {
		if len(report.Patterns) == 0 {
			report.Notes = append(report.Notes, "The A2A dispatcher returned a policy finding without a pattern name. Correct the response or its configured origin-scoped Agent Card trust.")
		}
		report.Notes = append(report.Notes, "A2A findings take the stricter of a2a_scanning.action and this server's response action (with response_scanning disabled, only core response pattern findings take its block); response_scanning suppress entries are not consulted.")
		if report.Allowed {
			report.Notes = append(report.Notes, "The effective action is warn, so runtime forwards this response and logs the A2A finding.")
		}
	} else if !report.Allowed && len(verdict.DLPMatches) == 0 {
		report.Remediation = mcpExplainRemediationFor(report.Patterns, serverName)
		for _, pattern := range report.Patterns {
			if !config.IsCoreResponsePatternName(pattern) {
				continue
			}
			if cfg.BuiltInLanguageRulesRequested() {
				if slices.ContainsFunc(cfg.ResponseScanning.Patterns, func(p config.ResponseScanPattern) bool {
					return strings.EqualFold(p.Name, pattern) && !config.IsShippedLanguageRule(p)
				}) {
					report.Notes = append(report.Notes, "a rule you or a bundle added is also named "+pattern+", and it may be the one that matched. That name can't be suppressed: rename your rule, or change its regex.")
				}
				report.Notes = append(report.Notes, "core response floor finding "+pattern+" cannot be suppressed through response_scanning. To stop phrase matches from refusing responses, set prompt_injection_detection.action: warn (or enabled: false); otherwise the pattern precision needs a fix in a release.")
			} else {
				// The core rules are off, so the match is a configured rule's.
				report.Notes = append(report.Notes, "the built-in core rule named "+pattern+" isn't running, so a rule you or a bundle added under that name matched. That name can't be suppressed: rename your rule, or change its regex.")
			}
		}
	}
	if !a2aActive && len(verdict.DLPMatches) > 0 && !scanner.HasInspectionLimit(verdict.DLPMatches) {
		report.Notes = append(report.Notes, "inbound DLP findings cannot be suppressed through response_scanning; Pipelock blocks them when this server's trust action is block.")
	}
	if report.Allowed && !a2aActive {
		report.Notes = append(report.Notes, "MCP response trust class "+trust+" maps this finding to warn; runtime forwards the response and logs the match.")
	}
	// Only worth saying when a suppress entry could actually match: for an
	// all-core or DLP-only block there is no suppression remediation, so
	// telling the operator to re-run with --server-name would contradict the
	// cannot-be-suppressed notes above.
	if serverName == "" && report.Remediation != nil {
		report.Notes = append(report.Notes,
			"no --server-name given: the suppress target is empty and no suppress entry can match. "+
				"Re-run with --server-name <name> matching how the proxy is launched.")
	}
	return report, nil
}

// effectiveMCPExplainAction matches inbound DLP enforcement: stripping a
// response cannot safely remove every credential representation, so strip
// becomes a block when DLP matched.
func effectiveMCPExplainAction(verdict jsonrpc.ScanVerdict) string {
	if len(verdict.DLPMatches) > 0 && verdict.Action == config.ActionStrip {
		return config.ActionBlock
	}
	return verdict.Action
}

// dedupeMCPResponsePatternNames returns the unique blocking response and DLP
// pattern names in sorted order.
func dedupeMCPResponsePatternNames(responseMatches []scanner.ResponseMatch, dlpMatches []scanner.TextDLPMatch, toolFindings []jsonrpc.ToolFinding) []string {
	seen := make(map[string]struct{}, len(responseMatches)+len(dlpMatches))
	for _, finding := range toolFindings {
		for _, m := range finding.Matches {
			if m.PatternName != "" {
				seen[m.PatternName] = struct{}{}
			}
		}
		for _, name := range finding.ToolPoison {
			if name != "" {
				seen[name] = struct{}{}
			}
		}
	}
	for _, m := range responseMatches {
		if m.PatternName != "" {
			seen[m.PatternName] = struct{}{}
		}
	}
	for _, m := range dlpMatches {
		if m.PatternName != "" {
			seen[m.PatternName] = struct{}{}
		}
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// mcpExplainRemediationFor builds the per-server suppress remediation: one
// entry per non-core blocking pattern, scoped to this server's response target.
// A nil result means every finding belongs to the immutable core floor.
func mcpExplainRemediationFor(patterns []string, serverName string) *mcpExplainRemediation {
	target := mcpResponseTargetDisplay(serverName)
	entries := make([]config.SuppressEntry, 0, len(patterns))
	for _, p := range patterns {
		if config.IsCoreResponsePatternName(p) {
			continue
		}
		entries = append(entries, config.SuppressEntry{
			Rule:   p,
			Path:   target,
			Reason: "false positive on first-party server " + serverNameOrPlaceholder(serverName),
		})
	}
	if len(entries) == 0 {
		return nil
	}
	return &mcpExplainRemediation{
		SuppressEntries:    entries,
		RequiresServerName: serverName == "",
		Caution: "Suppressing a response pattern allows that pattern's content through for " +
			"THIS server's responses only. Use it for a first-party server you control; a " +
			"first-party tool can still relay untrusted content, so prefer tightening detection " +
			"precision when the pattern itself is wrong.",
	}
}

func serverNameOrPlaceholder(serverName string) string {
	if serverName == "" {
		return "<server-name>"
	}
	return serverName
}

func printMCPExplainReport(w io.Writer, report mcpExplainReport) {
	_, _ = fmt.Fprintln(w, "Pipelock Explain - MCP Response")
	_, _ = fmt.Fprintln(w, "==============================")
	_, _ = fmt.Fprintf(w, "Config:  %s\n", report.ConfigFile)
	_, _ = fmt.Fprintf(w, "Mode:    %s\n", report.Mode)
	if report.ServerName != "" {
		_, _ = fmt.Fprintf(w, "Server:  %s\n", report.ServerName)
	}
	if id := report.Identity; id != nil {
		name := id.Name
		if name == "" {
			name = "(unnamed)"
		}
		_, _ = fmt.Fprintf(w, "Identity: %s (source %s, binding %s", name, id.Source, id.BindingMode)
		if id.Revision != "" {
			_, _ = fmt.Fprintf(w, ", revision %s", id.Revision)
		}
		_, _ = fmt.Fprintln(w, ")")
	}
	if report.Target != "" {
		_, _ = fmt.Fprintf(w, "Target:  %s\n", report.Target)
	}
	if report.TrustClass != "" {
		_, _ = fmt.Fprintf(w, "Trust:   %s\n", report.TrustClass)
	}
	_, _ = fmt.Fprintln(w)

	if report.Error != "" {
		_, _ = fmt.Fprintf(w, "Verdict: ERROR\n")
		_, _ = fmt.Fprintf(w, "Reason:  %s\n", report.Error)
		return
	}
	if report.Allowed {
		_, _ = fmt.Fprintln(w, "Verdict: ALLOWED")
		if report.Scanner != "" {
			_, _ = fmt.Fprintf(w, "Scanner: %s\n", report.Scanner)
			_, _ = fmt.Fprintf(w, "Action:  %s\n", report.Action)
		}
		if len(report.Patterns) > 0 {
			_, _ = fmt.Fprintf(w, "Patterns: %s\n", strings.Join(report.Patterns, ", "))
		}
		for _, note := range report.Notes {
			_, _ = fmt.Fprintf(w, "note: %s\n", note)
		}
		return
	}

	_, _ = fmt.Fprintln(w, "Verdict: BLOCKED")
	_, _ = fmt.Fprintf(w, "Scanner: %s\n", report.Scanner)
	_, _ = fmt.Fprintf(w, "Action:  %s\n", report.Action)
	if len(report.Patterns) > 0 {
		_, _ = fmt.Fprintf(w, "Patterns: %s\n", strings.Join(report.Patterns, ", "))
	}

	if report.Remediation != nil {
		_, _ = fmt.Fprintln(w)
		_, _ = fmt.Fprintln(w, "Remediation - add to config `suppress:`")
		for _, e := range report.Remediation.SuppressEntries {
			_, _ = fmt.Fprintf(w, "  - rule: %q\n    path: %q\n    reason: %q\n", e.Rule, e.Path, e.Reason)
		}
		if report.Remediation.RequiresServerName {
			_, _ = fmt.Fprintln(w, "  (launch the proxy with --server-name <name> so the target matches)")
		}
		_, _ = fmt.Fprintf(w, "  caution: %s\n", report.Remediation.Caution)
	}
	for _, note := range report.Notes {
		_, _ = fmt.Fprintf(w, "note: %s\n", note)
	}
}

// firstInspectionLimitPattern names the inspection limit that refused the
// content, so the note matches the limit that applied.
func firstInspectionLimitPattern(matches []scanner.TextDLPMatch) string {
	for _, match := range matches {
		if match.IsInspectionLimit() {
			return match.PatternName
		}
	}
	return ""
}

// responseIsToolsList reports whether a JSON-RPC response carries a result.tools
// array, the shape the runtime hands to the dedicated tool scanner.
func responseIsToolsList(line []byte) bool {
	var response struct {
		Result struct {
			Tools json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(line, &response); err != nil {
		return false
	}
	trimmed := bytes.TrimSpace(response.Result.Tools)
	return len(trimmed) > 0 && trimmed[0] == '['
}
