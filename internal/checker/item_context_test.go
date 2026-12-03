// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package checker_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/checker"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

func valueOf(t *testing.T, values []checker.ContextValue, name string) string {
	t.Helper()
	for _, v := range values {
		if v.Name == name {
			return v.Value
		}
	}
	t.Fatalf("field %s missing from %+v", name, values)
	return ""
}

func TestContentTypeField(t *testing.T) {
	for header, want := range map[string]string{
		"":                                  checker.AbsentNotDeclared,
		"text/html; charset=utf-8":          "html",
		"application/xhtml+xml":             "html",
		"application/json":                  "json",
		"application/problem+json":          "json",
		"text/xml":                          "xml",
		"application/atom+xml":              "xml",
		"text/markdown":                     "markdown",
		"text/plain":                        "plain",
		"text/javascript":                   "javascript",
		"text/css":                          "css",
		"text/csv":                          "csv",
		"image/png":                         "other",
		"not a media type;;":                "other",
		"TEXT/HTML":                         "html",
		"application/vnd.api.example+json ": "json",
		// Malformed parameters keep the media type the proxy scans by.
		"text/html; charset=utf-8; charset=latin1": "html",
		"application/json; charset":                "json",
		" Text/HTML ;;":                            "html",
		"text / html; charset":                     "other",
		"text/html/x; charset":                     "other",
	} {
		if got := checker.ContentTypeField(header); got.Value != want || got.Name != checker.FieldContentType {
			t.Errorf("%q: got %+v, want %s", header, got, want)
		}
	}
}

func TestFileFields(t *testing.T) {
	for _, tc := range []struct{ path, kind, role string }{
		{"", checker.AbsentNoPath, checker.AbsentNoPath},
		{"/work/repo/README.md", "doc", "other"},
		{"/work/repo/docs/guide.md", "doc", "docs"},
		{"src/tests/unit/parser_test.go", "code", "tests"},
		{"pkg/testdata/sample.json", "data", "tests"},
		{"web/locales/en.yaml", "config", "locale"},
		{"examples/demo/main.py", "code", "examples"},
		{"CHANGELOG.md", "doc", "changelog"},
		{"docs/HISTORY.rst", "doc", "changelog"},
		{"pkg/newsletter.ts", "code", "other"},     // a prefix alone isn't a changelog
		{"tests/history_test.go", "code", "tests"}, // nor does it hide the directory role
		{"src/changelog_parser.py", "code", "other"},
		{`C:\repo\fixtures\input.csv`, "data", "fixtures"},
		{"/var/log/app/server.log", "log", "other"},
		{"Makefile", "other", "other"},
		{"a/docs/b/c/deep.txt", "doc", "other"}, // only the last two directories count
	} {
		got := checker.FileFields(tc.path)
		if valueOf(t, got, checker.FieldFileKind) != tc.kind || valueOf(t, got, checker.FieldPathRole) != tc.role {
			t.Errorf("%q: got %+v, want %s/%s", tc.path, got, tc.kind, tc.role)
		}
	}
}

func TestMCPFields(t *testing.T) {
	for _, tc := range []struct {
		hasID  bool
		method string
		err    bool
		result bool
		want   string
	}{
		{true, "", false, true, "result"},
		{true, "", true, false, "error"},
		{false, "notifications/progress", false, false, "notification"},
		{true, "sampling/createMessage", false, false, "request"},
		{true, "", false, false, checker.AbsentUnparseable}, // id only: nothing proves a result
		// A method alongside a result or error claims two kinds at once.
		{true, "x", false, true, checker.AbsentUnparseable},
		{true, "x", true, false, checker.AbsentUnparseable},
		{false, "x", false, true, checker.AbsentUnparseable},
		{true, "", true, true, checker.AbsentUnparseable},
		{true, "x", true, true, checker.AbsentUnparseable},
	} {
		if got := checker.MCPMessageField(tc.hasID, tc.method, tc.err, tc.result).Value; got != tc.want {
			t.Errorf("%+v: got %s", tc, got)
		}
	}
	for method, want := range map[string]string{
		"": checker.AbsentNotDeclared, "tools/call": "tools_call", "resources/read": "resources_read",
		"prompts/get": "prompts_get", "tools/list": "other", "x-vendor/anything": "other",
	} {
		if got := checker.MCPMethodField(method).Value; got != want {
			t.Errorf("%q: got %s, want %s", method, got, want)
		}
	}
}

// Every surface carries exactly its fields, in order, each with a value from
// its vocabulary or an absent reason, always derived and untrusted.
func TestSurfaceContextShape(t *testing.T) {
	allowed := func(name, value string) bool {
		return slices.Contains(checker.Vocabulary[name], value) || slices.Contains(checker.AbsentReasons, value)
	}
	for _, surface := range []string{
		config.InjectionSurfaceMCPToolResult, config.InjectionSurfaceMCPToolDescription, config.InjectionSurfaceHTTPResponse,
		config.InjectionSurfaceBrowserShield, config.InjectionSurfaceHTTPRequestBody, config.InjectionSurfaceMCPToolInput,
		config.InjectionSurfaceScanAPI, config.InjectionSurfaceHookToolInput, config.InjectionSurfaceHookToolResult,
	} {
		got := checker.SurfaceContext(context.Background(), surface)
		fields := checker.SurfaceFields(surface)
		if len(got) != len(fields) {
			t.Fatalf("%s: got %+v, want fields %v", surface, got, fields)
		}
		for i, v := range got {
			if v.Name != fields[i] || v.Value != checker.AbsentNotObserved || v.Origin != checker.OriginDerived ||
				v.Trust != checker.TrustUntrusted || !allowed(v.Name, v.Value) {
				t.Fatalf("%s: field %d = %+v", surface, i, v)
			}
		}
	}
	for _, surface := range []string{config.InjectionSurfaceHTTPResponse, config.InjectionSurfaceBrowserShield} {
		if len(checker.SurfaceFields(surface)) == 0 {
			t.Fatalf("%s carries no fields; the surface name drifted from config", surface)
		}
	}
}

// A value outside the vocabulary, such as a raw path or host attached by
// mistake, never reaches an item: the field reports not_observed instead.
func TestSurfaceContextRejectsRawValues(t *testing.T) {
	ctx := checker.WithItemContext(context.Background(),
		checker.ContextValue{Name: checker.FieldFileKind, Value: "/home/someone/secret.txt", Origin: checker.OriginDerived, Trust: checker.TrustUntrusted},
		checker.ContextValue{Name: checker.FieldPathRole, Value: "tests", Origin: checker.OriginDerived, Trust: checker.TrustUntrusted},
		checker.ContextValue{Name: "host", Value: "api.vendor.example", Origin: checker.OriginDerived, Trust: checker.TrustUntrusted},
	)
	got := checker.SurfaceContext(ctx, config.InjectionSurfaceHookToolResult)
	if valueOf(t, got, checker.FieldFileKind) != checker.AbsentNotObserved || valueOf(t, got, checker.FieldPathRole) != "tests" {
		t.Fatalf("got %+v", got)
	}
	for _, v := range got {
		if v.Name == "host" || strings.Contains(v.Value, "/") || strings.Contains(v.Value, ".example") {
			t.Fatalf("raw value leaked: %+v", v)
		}
	}
}

func TestWithItemContextLaterValueWins(t *testing.T) {
	ctx := checker.WithItemContext(context.Background(), checker.ContentTypeField("text/plain"))
	ctx = checker.WithItemContext(ctx, checker.ContentTypeField("application/json"))
	if got := valueOf(t, checker.SurfaceContext(ctx, config.InjectionSurfaceHTTPResponse), checker.FieldContentType); got != "json" {
		t.Fatalf("got %s", got)
	}
	var none context.Context // a nil context is part of the contract
	if got := checker.SurfaceContext(none, config.InjectionSurfaceHTTPResponse); len(got) != 1 {
		t.Fatalf("nil context: %+v", got)
	}
}

func TestWithItemContextDefaultsKeepsExisting(t *testing.T) {
	ctx := checker.WithItemContext(context.Background(), checker.MCPMethodField("tools/call"))
	ctx = checker.WithItemContextDefaults(ctx,
		checker.AbsentField(checker.FieldMCPMethod, checker.AbsentNotCorrelated),
		checker.MCPMessageField(true, "", false, true))
	got := checker.SurfaceContext(ctx, config.InjectionSurfaceMCPToolResult)
	if valueOf(t, got, checker.FieldMCPMethod) != "tools_call" || valueOf(t, got, checker.FieldMCPMessage) != "result" {
		t.Fatalf("got %+v", got)
	}
	bare := checker.WithItemContextDefaults(context.Background(), checker.AbsentField(checker.FieldMCPMethod, checker.AbsentNotCorrelated))
	if valueOf(t, checker.SurfaceContext(bare, config.InjectionSurfaceMCPToolResult), checker.FieldMCPMethod) != checker.AbsentNotCorrelated {
		t.Fatal("default not applied to an empty context")
	}
}
