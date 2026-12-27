// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package conformance_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/testwalk"
)

var receiptEmissionCalls = strings.Fields(
	"emitReceiptDecision emitAdmittedReceiptDecision emitMCPStandaloneStreamReceipt emitMCPStreamDiagnostic emitMCPOutcomeReceipt emitMCPToolReceipt " +
		"EmitDeferredResolutionReceipt emitDeferredResolutionReceipt emitMCPDeferredKillSwitchReceipt confirmMCPResponseEffect " +
		"emitForwardReceipt emitFetchReceipt emitReverseReceipt emitReverseStreamReceipt emitTunnelReceipt emitWSReceipt " +
		"emitRecordedReceipt emitLegacyRecordedReceipt emitRequiredReceipt emitRequestPolicyReceipt confirmResponseDecision confirmResponseOrBlock " +
		"interceptConfirmResponseOrBlock interceptEmitReceiptOrBlock interceptEmitRequiredReceipt interceptEmitOutcomeReceipt " +
		"emitOutcomeReceipt emitObservedOutcomeReceipt emitOutcomeReceiptWithPattern " +
		"recordIssuerQueryAllow recordIssuerCookieAllow recordIssuerCookieAllows recordCredentialAudienceAllow recordCredentialAudienceAllows " +
		"emitDeferredReceipt emitAllowPathReceipt emitReceiptFailureMarker recordReceiptEmitterUnavailable " +
		"emitReceipt emitFrameReceipt emitMCPReceiptDecision emitMCPOutcome emitMCPToolScanReceipt " +
		"emitForwardDenial emitHoldFailureResolution emitKillSwitchDenialReceipt confirmShieldIntervention " +
		"commitAllow ensure blockCrossMessageIncomplete closeCrossMessageIncomplete closeUpstreamCrossMessage sseFindingReceiptConfirmer emitV1 " +
		"emitCredentialAudienceReceipt emitCredentialAudienceReceiptWithFallback emitRequiredV2Receipt emitReceiptFailureMarkerWithLogger " +
		"emitReceiptDecisionWithControl EmitMCPDecision EmitMCPGroupDecision emitMCPDecision emitMCPV2Decision emitMCPBlockedOutcomeReceipt " +
		"emitReceiptWithEmitter emitRequiredReceiptWithEmitter interceptEmitReceipt interceptEmitResponseReceipt " +
		"emitV2Receipt emitV2 emitRequiredV2 emitGroupV2Receipt emitDLPWarn EmitDLPWarning " +
		"EmitSessionOpen EmitSessionClose EmitHeartbeat EmitRequiredHeartbeat EmitTranscriptRoot prepareNativeAEL " +
		"BuildProxyDecisionReceipt BuildProxyDecisionWithSpansReceipt BuildSecretEgressDecisionReceipt " +
		"SignReceipt EmitBatch RecordPrescanned AppendPrescanned AppendPrescannedPreAdvance buildReceipt confirmMCPCardAcceptance " +
		"admitV3CardAcceptance sseFindingDelivery legacySSEFindingConfirmer recordEffectRefusal " +
		"RecordApproval AdmitHeld admitV3HeldSend refuseV3HeldIntent confirmV3HeldSend refuseV3HoldAdmission")

type receiptProducerAttribution struct {
	Fields string `json:"fields"`
	When   string `json:"when"`
}

type receiptBindingRegistry struct {
	Attribution map[string]receiptProducerAttribution `json:"emit_attribution"`
	EmitSites   map[string]string                     `json:"emit_sites"`
	Exclusions  map[string]string                     `json:"emit_exclusions"`
	Forwarders  map[string]string                     `json:"emit_forwarders"`
	Enums       map[string][]string                   `json:"enums"`
}

type receiptEmissionSite struct {
	key      string
	position token.Position
}

const regenerateReceiptV3 = "Run python3 sdk/conformance/generate_receipt_v3.py to regenerate the spec and schemas."

func TestReceiptV3EmitterBindings(t *testing.T) {
	root := "../.."
	raw, err := os.ReadFile(filepath.Join(root, "sdk", "receipt-v3", "registry.json"))
	if err != nil {
		t.Fatal(err)
	}
	var registry receiptBindingRegistry
	if err := json.Unmarshal(raw, &registry); err != nil {
		t.Fatal(err)
	}

	discovered, err := discoverReceiptEmissionSites(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, issue := range receiptBindingIssues(registry, discovered) {
		t.Error(issue)
	}
}

func discoverReceiptEmissionSites(root string, skipEnvDirs []string) ([]receiptEmissionSite, error) {
	var discovered []receiptEmissionSite
	fset := token.NewFileSet()
	err := testwalk.WalkGoFiles(root, testwalk.Options{EnvSkipDirs: skipEnvDirs}, func(file testwalk.GoFile) error {
		src, err := file.Read()
		if err != nil {
			return fmt.Errorf("read emission sites in %s: %w", file.Path, err)
		}
		parsed, err := parser.ParseFile(fset, file.Path, src, parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse emission sites in %s: %w", file.Path, err)
		}
		sites, err := receiptEmissionSites(fset, file.Rel, parsed)
		if err != nil {
			return err
		}
		discovered = append(discovered, sites...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return discovered, nil
}

func TestDiscoverReceiptEmissionSitesProjectBoundary(t *testing.T) {
	writeFile := func(t *testing.T, base, rel, content string) {
		t.Helper()
		full := filepath.Join(base, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	const (
		validEmit    = "package p\nfunc f() { emitReceipt(1) }\n"
		ignoredEmit  = "//go:build ignore\n\npackage main\nfunc main() { EmitSessionClose(1) }\n"
		foreignEmit  = "package runtime\nfunc f() { ensure(1) }\n"
		invalidGoSrc = "package p\nfunc broken( {\n"
	)

	t.Run("skips non-project trees and keeps all project coverage", func(t *testing.T) {
		parent := t.TempDir()
		repo := filepath.Join(parent, "repo")
		writeFile(t, repo, "go.mod", "module example.com/project\n\ngo 1.26\n")

		// Project sources that MUST be discovered.
		writeFile(t, repo, "internal/proxy/forward.go", validEmit)
		writeFile(t, repo, "pkg/newfeature/emit.go", validEmit)
		writeFile(t, repo, "scripts/fixture.go", ignoredEmit)
		// Nested first-party sub-module stays in scope.
		writeFile(t, repo, "sdk/sub/go.mod", "module example.com/project/sdk/sub\n\ngo 1.26\n")
		writeFile(t, repo, "sdk/sub/emit.go", validEmit)
		// A project directory containing pkg/tool without Go toolchain markers must still be scanned.
		writeFile(t, repo, "pkg/tool/helper.go", validEmit)
		// A non-stdlib src/go.mod skips only src/ (nested module), not sibling project code.
		writeFile(t, repo, "sub/src/go.mod", "module example.com/sub\n\ngo 1.26\n")
		writeFile(t, repo, "sub/src/ignored.go", invalidGoSrc)
		writeFile(t, repo, "sub/other/emit.go", validEmit)

		// 1. Full unpacked Go binary toolchain inside the worktree.
		writeFile(t, repo, "go/VERSION", "go1.27.3\ntime 2026-10-19T22:20:36Z\n")
		writeFile(t, repo, "go/go.env", "GO111MODULE=\n")
		writeFile(t, repo, "go/bin/go", "#!/bin/sh\n")
		writeFile(t, repo, "go/pkg/tool/linux_amd64/compile", "")
		writeFile(t, repo, "go/src/go.mod", "module std\n\ngo 1.27\n")
		writeFile(t, repo, "go/src/runtime/tracebuf.go", foreignEmit)
		writeFile(t, repo, "go/test/syntax/bad.go", invalidGoSrc)

		// 2. Stripped Go binary toolchain without src/.
		writeFile(t, repo, "tools/custom-go/pkg/tool/linux_amd64/compile", "")
		writeFile(t, repo, "tools/custom-go/bin/go", "#!/bin/sh\n")
		writeFile(t, repo, "tools/custom-go/test/bad.go", invalidGoSrc)

		// 3. Unbuilt Go source checkout without pkg/tool/.
		writeFile(t, repo, "go-src/src/go.mod", "// comment\nmodule std\n")
		writeFile(t, repo, "go-src/src/runtime/tracebuf.go", foreignEmit)
		writeFile(t, repo, "go-src/test/bad.go", invalidGoSrc)

		// 4. Separate nested Go module.
		writeFile(t, repo, "tools/demo-metrics/go.mod", "module example.com/demo\n\ngo 1.26\n")
		writeFile(t, repo, "tools/demo-metrics/main.go", foreignEmit)

		// 5. Go package-discovery ignores and JS dependencies.
		writeFile(t, repo, ".go/test/bad.go", invalidGoSrc)
		writeFile(t, repo, ".cache/bad.go", invalidGoSrc)
		writeFile(t, repo, "_tools/bad.go", invalidGoSrc)
		writeFile(t, repo, "vendor/example.com/lib/lib.go", foreignEmit)
		writeFile(t, repo, "testdata/bad.go", invalidGoSrc)
		writeFile(t, repo, "node_modules/pkg/bad.go", invalidGoSrc)

		// 6. Active Go environment directory placed inside the worktree without go.mod.
		writeFile(t, repo, "sandbox-gopath/src/legacy/bad.go", invalidGoSrc)
		// 7. Module cache under repo when GOPATH equals repo itself.
		writeFile(t, repo, "pkg/mod/legacy/bad.go", invalidGoSrc)

		skipDirs := []string{
			parent, // ancestor of repo must not skip repo
			repo,   // repo itself must not be skipped
			filepath.Join(repo, "sandbox-gopath"),
			filepath.Join(repo, "pkg", "mod"),
		}
		sites, err := discoverReceiptEmissionSites(repo, skipDirs)
		if err != nil {
			t.Fatalf("discoverReceiptEmissionSites failed: %v", err)
		}

		var gotFiles []string
		for _, site := range sites {
			gotFiles = append(gotFiles, site.position.Filename)
		}
		slices.Sort(gotFiles)
		wantFiles := []string{
			"internal/proxy/forward.go",
			"pkg/newfeature/emit.go",
			"pkg/tool/helper.go",
			"scripts/fixture.go",
			"sdk/sub/emit.go",
			"sub/other/emit.go",
		}
		if !slices.Equal(gotFiles, wantFiles) {
			t.Fatalf("discovered files = %v, want %v", gotFiles, wantFiles)
		}
	})

	t.Run("relative dot-dot root is not skipped", func(t *testing.T) {
		repo := t.TempDir()
		writeFile(t, repo, "go.mod", "module example.com/project\n\ngo 1.26\n")
		writeFile(t, repo, "internal/proxy/forward.go", validEmit)
		sub := filepath.Join(repo, "sdk", "conformance")
		if err := os.MkdirAll(sub, 0o750); err != nil {
			t.Fatal(err)
		}
		t.Chdir(sub)

		sites, err := discoverReceiptEmissionSites("../..", nil)
		if err != nil {
			t.Fatalf("discoverReceiptEmissionSites(../..) failed: %v", err)
		}
		if len(sites) != 1 || sites[0].position.Filename != "internal/proxy/forward.go" {
			t.Fatalf("got sites %+v, want internal/proxy/forward.go", sites)
		}
	})

	t.Run("syntax error in project file still fails closed", func(t *testing.T) {
		repo := t.TempDir()
		writeFile(t, repo, "go.mod", "module example.com/project\n\ngo 1.26\n")
		writeFile(t, repo, "internal/proxy/broken.go", invalidGoSrc)

		_, err := discoverReceiptEmissionSites(repo, nil)
		if err == nil || !strings.Contains(err.Error(), "parse emission sites") {
			t.Fatalf("got err %v, want parse emission sites error", err)
		}
	})

	t.Run("goEnvSkipDirs reads active Go environment paths", func(t *testing.T) {
		repo := t.TempDir()
		writeFile(t, repo, "go.mod", "module example.com/project\n\ngo 1.26\n")
		writeFile(t, repo, "internal/proxy/forward.go", validEmit)
		writeFile(t, repo, "custom-goroot/test/bad.go", invalidGoSrc)
		writeFile(t, repo, "custom-gopath/src/legacy/bad.go", invalidGoSrc)
		writeFile(t, repo, "custom-modcache/legacy/bad.go", invalidGoSrc)
		writeFile(t, repo, "custom-gocache/bad.go", invalidGoSrc)

		t.Setenv("GOROOT", filepath.Join(repo, "custom-goroot"))
		t.Setenv("GOPATH", strings.Join([]string{
			filepath.Join(repo, "custom-gopath"),
			filepath.Join(repo, "missing-gopath"),
		}, string(os.PathListSeparator)))
		t.Setenv("GOMODCACHE", filepath.Join(repo, "custom-modcache"))
		t.Setenv("GOCACHE", filepath.Join(repo, "custom-gocache"))
		t.Setenv("GOTOOLDIR", "")

		sites, err := discoverReceiptEmissionSites(repo, testwalk.GoEnvSkipDirs())
		if err != nil {
			t.Fatalf("discoverReceiptEmissionSites with goEnvSkipDirs failed: %v", err)
		}
		if len(sites) != 1 || sites[0].position.Filename != "internal/proxy/forward.go" {
			t.Fatalf("got sites %+v, want only internal/proxy/forward.go", sites)
		}
	})
}

func receiptBindingIssues(registry receiptBindingRegistry, sites []receiptEmissionSite) []string {
	var issues []string
	discovered := make(map[string]bool, len(sites))
	for _, site := range sites {
		key := site.key
		discovered[key] = true
		_, bound := registry.EmitSites[key]
		_, excluded := registry.Exclusions[key]
		_, forwarded := registry.Forwarders[key]
		switch {
		case (bound && excluded) || (forwarded && (bound || excluded)):
			issues = append(issues, fmt.Sprintf("duplicate emission binding %s (%s)", key, site.position))
		case !bound && !excluded && !forwarded:
			issues = append(issues, fmt.Sprintf("unbound emission site %s (%s). In sdk/receipt-v3/registry.json, add this key to emit_sites with its effect boundary and to emit_attribution with \"when\" and \"fields\" (the condition and Group B field rule). For a shared forwarder or an out-of-profile site, add it to emit_forwarders or emit_exclusions with a reason. %s", key, site.position, regenerateReceiptV3))
		}
		if entry, ok := registry.Attribution[key]; bound && ok {
			if strings.TrimSpace(entry.Fields) == "" || strings.TrimSpace(entry.When) == "" {
				issues = append(issues, fmt.Sprintf("producer attribution for %s (%s) requires both \"when\" and \"fields\"", key, site.position))
			}
		}
	}
	for _, bindings := range []map[string]string{registry.Exclusions, registry.Forwarders} {
		for key, reason := range bindings {
			if !discovered[key] || strings.TrimSpace(reason) == "" {
				issues = append(issues, fmt.Sprintf("unknown or undocumented emission site %s", key))
			}
		}
	}
	for key := range registry.Attribution {
		if _, ok := registry.EmitSites[key]; !ok {
			issues = append(issues, fmt.Sprintf("producer attribution has no effect binding %s", key))
		}
	}
	for key, boundary := range registry.EmitSites {
		if _, ok := registry.Attribution[key]; !ok {
			issues = append(issues, fmt.Sprintf("effect binding has no producer attribution %s", key))
		}
		if !discovered[key] {
			issues = append(issues, fmt.Sprintf("unknown emission site %s. Remove or update its emit_sites and emit_attribution entries in sdk/receipt-v3/registry.json. %s", key, regenerateReceiptV3))
		}
		if !slices.Contains(registry.Enums["boundary"], boundary) {
			issues = append(issues, fmt.Sprintf("invalid effect boundary for %s: %s", key, boundary))
		}
	}
	slices.Sort(issues)
	return issues
}

func receiptEmissionSites(fset *token.FileSet, path string, file *ast.File) ([]receiptEmissionSite, error) {
	var sites []receiptEmissionSite
	counts := make(map[string]int)
	for _, decl := range file.Decls {
		owner := "package"
		if fn, ok := decl.(*ast.FuncDecl); ok {
			owner = fn.Name.Name
			if fn.Recv != nil {
				var receiver bytes.Buffer
				if err := printer.Fprint(&receiver, token.NewFileSet(), fn.Recv.List[0].Type); err != nil {
					return nil, fmt.Errorf("format receiver for %s/%s: %w", path, owner, err)
				}
				owner = "(" + receiver.String() + ")." + owner
			}
		}
		var fingerprintErr error
		ast.PreorderStack(decl, nil, func(node ast.Node, parents []ast.Node) bool {
			if fingerprintErr != nil {
				return false
			}
			callee := receiptEmissionName(node, file)
			if callee == "" && (path == "internal/proxy/receipt_v3.go" || path == "internal/mcp/receipt_v3.go") {
				if call, ok := node.(*ast.CallExpr); ok {
					if selector, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
						if receiver, ok := ast.Unparen(selector.X).(*ast.SelectorExpr); ok && receiver.Sel.Name == "gate" {
							switch selector.Sel.Name {
							case "Admit", "AdmitBatch", "AdmitDenialDelivery", "Refuse":
								callee = selector.Sel.Name
							}
						}
					}
				}
			}
			if callee == "" && strings.HasPrefix(path, "internal/mcp/") {
				if call, ok := node.(*ast.CallExpr); ok {
					switch name := calledName(call); name {
					case "commitRelease", "settle", "settleResult":
						callee = name
					case "write":
						if target, ok := ast.Unparen(call.Fun).(*ast.Ident); ok &&
							target.Name == name && path == "internal/mcp/outcome.go" && owner == "(*mcpOutcomeHandle).emit" {
							callee = name
						}
					}
				}
			}
			if callee == "" {
				return true
			}
			position := fset.PositionFor(node.Pos(), false)
			position.Filename = path
			fingerprint, err := receiptEmissionFingerprint(node, parents)
			if err != nil {
				fingerprintErr = fmt.Errorf("fingerprint emission site %s at %s: %w", callee, position, err)
				return false
			}
			key := path + "/" + owner + "/" + callee + "/" + fingerprint
			counts[key]++
			if count := counts[key]; count > 1 {
				key = fmt.Sprintf("%s-%d", key, count)
			}
			sites = append(sites, receiptEmissionSite{key: key, position: position})
			return true
		})
		if fingerprintErr != nil {
			return nil, fingerprintErr
		}
	}
	return sites, nil
}

func receiptEmissionName(node ast.Node, file *ast.File) string {
	switch node := node.(type) {
	case *ast.CallExpr:
		callee := calledName(node)
		if slices.Contains(receiptEmissionCalls, callee) || directReceiptEmission(node, callee) {
			return callee
		}
	case *ast.CompositeLit:
		return receiptConstruction(node, file)
	}
	return ""
}

// Hash the emitting expression and the headers of its enclosing control flow.
// An empty file set prints syntax independently of source layout and comments.
func receiptEmissionFingerprint(node ast.Node, parents []ast.Node) (string, error) {
	var syntax bytes.Buffer
	var printErr error
	noPositions := token.NewFileSet()
	write := func(label string, parts ...ast.Node) {
		syntax.WriteString(label)
		for _, part := range parts {
			syntax.WriteByte(0)
			if part != nil && printErr == nil {
				printErr = printer.Fprint(&syntax, noPositions, part)
			}
		}
		syntax.WriteByte(0)
	}
	for i, parent := range parents {
		switch parent := parent.(type) {
		case *ast.IfStmt:
			write("if", parent.Init, parent.Cond)
			if i+1 < len(parents) && parents[i+1] == parent.Else {
				write("else")
			}
		case *ast.SwitchStmt:
			write("switch", parent.Init, parent.Tag)
		case *ast.TypeSwitchStmt:
			write("type-switch", parent.Init, parent.Assign)
		case *ast.CaseClause:
			write("case")
			for _, expr := range parent.List {
				write("case-expression", expr)
			}
		case *ast.CommClause:
			write("select-case", parent.Comm)
		case *ast.ForStmt:
			write("for", parent.Init, parent.Cond, parent.Post)
		case *ast.RangeStmt:
			write("range "+parent.Tok.String(), parent.Key, parent.Value, parent.X)
		case *ast.DeferStmt:
			write("defer")
		case *ast.GoStmt:
			write("go")
		}
	}
	write("emission", node)
	if printErr != nil {
		return "", printErr
	}
	sum := sha256.Sum256(syntax.Bytes())
	return fmt.Sprintf("%x", sum[:8]), nil
}

func TestReceiptV3EmitterBindingChanges(t *testing.T) {
	const (
		path         = "proxy/forward.go"
		upstreamSend = "upstream_send"
		emit         = `emitReceipt(ReceiptOptions{Verdict: "allow"})`
	)
	discover := func(t *testing.T, source string) []receiptEmissionSite {
		t.Helper()
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, source, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		sites, err := receiptEmissionSites(fset, path, file)
		if err != nil {
			t.Fatal(err)
		}
		return sites
	}
	base := "package proxy\nfunc (*Proxy) forward() {\nif admitted {\n" + emit + "\n}\n}\n"
	original := discover(t, base)
	if len(original) != 1 {
		t.Fatalf("got %d original sites, want 1", len(original))
	}
	key := original[0].key
	registry := receiptBindingRegistry{
		Attribution: map[string]receiptProducerAttribution{
			key: {Fields: "Use the request policy snapshot.", When: "The request is admitted."},
		},
		EmitSites: map[string]string{key: upstreamSend},
		Enums:     map[string][]string{"boundary": {upstreamSend}},
	}
	for _, tc := range []struct {
		name        string
		source      string
		newSite     bool
		staleSite   bool
		newSiteLine int
	}{
		{
			name: "unrelated insertion",
			source: strings.NewReplacer(
				"func", "var unrelated = true\n\nfunc",
				emit, "recordMetric()\nemitReceipt(ReceiptOptions{\nVerdict: \"allow\", // retained verdict\n})",
			).Replace(base),
		},
		{
			name:    "parenthesized emitter",
			source:  strings.Replace(base, emit, "(emitReceipt)(ReceiptOptions{Verdict: \"warn\"})", 1),
			newSite: true, staleSite: true, newSiteLine: 4,
		},
		{
			name:    "unbound call before bound call",
			source:  strings.Replace(base, emit, `emitReceipt(ReceiptOptions{Verdict: "warn"})`+"\n"+emit, 1),
			newSite: true, newSiteLine: 4,
		},
		{
			name:    "identical unbound call",
			source:  strings.Replace(base, emit, emit+"\n"+emit, 1),
			newSite: true, newSiteLine: 5,
		},
		{
			name:      "removed call",
			source:    strings.Replace(base, emit, "", 1),
			staleSite: true,
		},
		{
			name:    "changed branch condition",
			source:  strings.Replace(base, "if admitted", "if !admitted", 1),
			newSite: true, staleSite: true, newSiteLine: 4,
		},
		{
			name:    "changed field value",
			source:  strings.Replace(base, "allow", "block", 1),
			newSite: true, staleSite: true, newSiteLine: 4,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sites := discover(t, tc.source)
			issues := receiptBindingIssues(registry, sites)
			if tc.newSite {
				var newKey string
				for _, site := range sites {
					if site.key != key {
						newKey = site.key
						break
					}
				}
				if newKey == "" || !strings.HasPrefix(newKey, path+"/(*Proxy).forward/emitReceipt/") {
					t.Fatalf("expected a new emission key, got %q", newKey)
				}
				message := fmt.Sprintf("unbound emission site %s (%s:%d:1).", newKey, path, tc.newSiteLine)
				var diagnostic string
				for _, issue := range issues {
					if strings.HasPrefix(issue, message) {
						diagnostic = issue
						break
					}
				}
				for _, instruction := range []string{
					message, "sdk/receipt-v3/registry.json", "emit_sites with its effect boundary",
					`emit_attribution with "when" and "fields"`, regenerateReceiptV3,
				} {
					if !strings.Contains(diagnostic, instruction) {
						t.Fatalf("missing %q in diagnostic: %v", instruction, issues)
					}
				}
				t.Log(diagnostic)
			}
			if tc.staleSite && !slices.ContainsFunc(issues, func(issue string) bool {
				return strings.HasPrefix(issue, "unknown emission site "+key+".")
			}) {
				t.Fatalf("missing stale binding diagnostic for %s: %v", key, issues)
			}
			want := 0
			if tc.newSite {
				want++
			}
			if tc.staleSite {
				want++
			}
			if len(issues) != want {
				t.Fatalf("got %d binding issues, want %d: %v", len(issues), want, issues)
			}
			if want == 0 {
				t.Logf("binding %s still matches after moving from line %d to line %d", key, original[0].position.Line, sites[0].position.Line)
			}
		})
	}
}

func calledName(call *ast.CallExpr) string {
	switch target := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		return target.Name
	case *ast.SelectorExpr:
		return target.Sel.Name
	default:
		return ""
	}
}

// Receipt emitters take one decision or options value. Audit emitters take a
// context and event arguments. Check the call even when its options are built
// elsewhere, including through interface-typed receivers and function fields.
func directReceiptEmission(call *ast.CallExpr, name string) bool {
	return (name == "Emit" || name == "EmitDurable") && len(call.Args) == 1
}

func receiptConstruction(lit *ast.CompositeLit, file *ast.File) string {
	if len(lit.Elts) == 0 {
		return ""
	}
	switch typ := lit.Type.(type) {
	case *ast.Ident:
		if file.Name.Name == "receipt" && (typ.Name == "ActionRecord" || typ.Name == "Receipt" || typ.Name == "EvidenceReceipt") {
			return typ.Name
		}
	case *ast.SelectorExpr:
		pkg, ok := typ.X.(*ast.Ident)
		if !ok || typ.Sel.Name != "ActionRecord" && typ.Sel.Name != "Receipt" && typ.Sel.Name != "EvidenceReceipt" {
			return ""
		}
		for _, imp := range file.Imports {
			path := strings.Trim(imp.Path.Value, "\"")
			if path != "github.com/luckyPipewrench/pipelock/internal/receipt" &&
				path != "github.com/luckyPipewrench/pipelock/internal/contract/receipt" {
				continue
			}
			name := "receipt"
			if imp.Name != nil {
				name = imp.Name.Name
			}
			if pkg.Name == name {
				return typ.Sel.Name
			}
		}
	}
	return ""
}
