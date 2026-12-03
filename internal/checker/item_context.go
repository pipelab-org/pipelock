// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package checker

import (
	"context"
	"mime"
	"path"
	"slices"
	"strings"
)

// OriginDerived labels a context value Pipelock computed from traffic it
// observed. The inputs (headers, tool arguments, envelopes) are controlled by
// an agent or an upstream, so derived values are always untrusted.
const OriginDerived = "pipelock_derived"

// Context field names. Every value is a fixed category; raw paths, hosts,
// URLs, header values and tool arguments never enter an item.
const (
	FieldContentType = "content_type"
	FieldFileKind    = "file_kind"
	FieldPathRole    = "path_role"
	FieldMCPMessage  = "mcp_message"
	FieldMCPMethod   = "mcp_method"
)

// Absent reasons. A surface always carries its fields; a missing value says
// why it is missing instead of being omitted.
const (
	AbsentNotObserved   = "absent:not_observed"   // this path does not supply the field
	AbsentNotDeclared   = "absent:not_declared"   // the message carried no value
	AbsentNoPath        = "absent:no_path"        // the tool call names no file
	AbsentNotCorrelated = "absent:not_correlated" // the request was not matched to this response
	AbsentUnparseable   = "absent:unparseable"    // the message could not be parsed
)

// surfaceFields lists the context fields each surface carries. Surfaces not
// listed carry none.
var surfaceFields = map[string][]string{
	"http_response":    {FieldContentType},
	"browser_shield":   {FieldContentType},
	"hook_tool_input":  {FieldFileKind, FieldPathRole},
	"hook_tool_result": {FieldFileKind, FieldPathRole},
	"mcp_tool_result":  {FieldMCPMessage, FieldMCPMethod},
	"mcp_tool_input":   {FieldMCPMethod},
}

// Vocabulary lists every value a field may take, besides absent reasons.
var Vocabulary = map[string][]string{
	FieldContentType: {"html", "json", "xml", "markdown", "plain", "javascript", "css", "csv", "other"},
	FieldFileKind:    {"doc", "code", "config", "data", "log", "other"},
	FieldPathRole:    {"tests", "docs", "fixtures", "locale", "examples", "changelog", "other"},
	FieldMCPMessage:  {"result", "error", "notification", "request"},
	FieldMCPMethod:   {"tools_call", "resources_read", "prompts_get", "other"},
}

// AbsentReasons lists every absent value.
var AbsentReasons = []string{AbsentNotObserved, AbsentNotDeclared, AbsentNoPath, AbsentNotCorrelated, AbsentUnparseable}

// SurfaceFields returns the context fields a surface carries.
func SurfaceFields(surface string) []string {
	return append([]string(nil), surfaceFields[surface]...)
}

func derived(name, value string) ContextValue {
	return ContextValue{Name: name, Value: value, Origin: OriginDerived, Trust: TrustUntrusted}
}

type itemContextKey struct{}

// WithItemContext attaches derived context values for the next checker item
// built from ctx. Later values for the same field replace earlier ones.
func WithItemContext(ctx context.Context, values ...ContextValue) context.Context {
	prior, _ := ctx.Value(itemContextKey{}).([]ContextValue)
	merged := append([]ContextValue(nil), prior...)
	for _, v := range values {
		replaced := false
		for i := range merged {
			if merged[i].Name == v.Name {
				merged[i], replaced = v, true
			}
		}
		if !replaced {
			merged = append(merged, v)
		}
	}
	return context.WithValue(ctx, itemContextKey{}, merged)
}

// WithItemContextDefaults attaches values only for fields ctx does not
// already carry, so a caller with better evidence keeps its value.
func WithItemContextDefaults(ctx context.Context, values ...ContextValue) context.Context {
	prior, _ := ctx.Value(itemContextKey{}).([]ContextValue)
	var missing []ContextValue
	for _, v := range values {
		if !slices.ContainsFunc(prior, func(p ContextValue) bool { return p.Name == v.Name }) {
			missing = append(missing, v)
		}
	}
	if len(missing) == 0 {
		return ctx
	}
	return WithItemContext(ctx, missing...)
}

// SurfaceContext returns exactly the surface's fields, in order: the value
// attached to ctx when it is in the field's vocabulary, else an absent reason.
func SurfaceContext(ctx context.Context, surface string) []ContextValue {
	fields := surfaceFields[surface]
	if len(fields) == 0 {
		return nil
	}
	var attached []ContextValue
	if ctx != nil {
		attached, _ = ctx.Value(itemContextKey{}).([]ContextValue)
	}
	out := make([]ContextValue, 0, len(fields))
	for _, name := range fields {
		value := AbsentNotObserved
		for _, v := range attached {
			if v.Name == name && allowedValue(name, v.Value) {
				value = v.Value
			}
		}
		out = append(out, derived(name, value))
	}
	return out
}

func allowedValue(name, value string) bool {
	for _, v := range Vocabulary[name] {
		if v == value {
			return true
		}
	}
	for _, v := range AbsentReasons {
		if v == value {
			return true
		}
	}
	return false
}

// ContentTypeField maps a Content-Type header value to a category.
func ContentTypeField(header string) ContextValue {
	if strings.TrimSpace(header) == "" {
		return derived(FieldContentType, AbsentNotDeclared)
	}
	media, _, err := mime.ParseMediaType(header)
	if err != nil {
		// A malformed parameter (duplicate or bare) must not hide the media
		// type the proxy itself scans by, so fall back to the essence before
		// the first ';', as the browser shield's classifier does.
		media = mediaTypeEssence(header)
	}
	switch {
	case media == "text/html" || media == "application/xhtml+xml":
		return derived(FieldContentType, "html")
	case media == "application/json" || strings.HasSuffix(media, "+json") || media == "application/x-ndjson":
		return derived(FieldContentType, "json")
	case media == "application/xml" || media == "text/xml" || strings.HasSuffix(media, "+xml"):
		return derived(FieldContentType, "xml")
	case media == "text/markdown" || media == "text/x-markdown":
		return derived(FieldContentType, "markdown")
	case media == "text/plain":
		return derived(FieldContentType, "plain")
	case media == "application/javascript" || media == "text/javascript" || media == "application/ecmascript":
		return derived(FieldContentType, "javascript")
	case media == "text/css":
		return derived(FieldContentType, "css")
	case media == "text/csv":
		return derived(FieldContentType, "csv")
	}
	return derived(FieldContentType, "other")
}

var fileKinds = map[string]string{
	".md": "doc", ".markdown": "doc", ".rst": "doc", ".txt": "doc", ".adoc": "doc", ".org": "doc",
	".go": "code", ".py": "code", ".js": "code", ".mjs": "code", ".cjs": "code", ".ts": "code", ".tsx": "code",
	".jsx": "code", ".rs": "code", ".java": "code", ".kt": "code", ".c": "code", ".h": "code", ".cc": "code",
	".cpp": "code", ".hpp": "code", ".cs": "code", ".rb": "code", ".php": "code", ".swift": "code",
	".sh": "code", ".bash": "code", ".zsh": "code", ".ps1": "code", ".sql": "code", ".html": "code", ".css": "code",
	".yaml": "config", ".yml": "config", ".toml": "config", ".ini": "config", ".cfg": "config", ".conf": "config",
	".env": "config", ".properties": "config",
	".json": "data", ".jsonl": "data", ".csv": "data", ".tsv": "data", ".xml": "data", ".parquet": "data",
	".log": "log",
}

// changelogNames are whole base names (extension removed) that mark release
// history; a name that only starts with one, such as newsletter, does not.
var changelogNames = map[string]bool{
	"changelog": true, "changes": true, "news": true, "history": true,
	"release_notes": true, "release-notes": true, "releases": true,
}

var pathRoles = map[string]string{
	"test": "tests", "tests": "tests", "__tests__": "tests", "spec": "tests", "specs": "tests", "testdata": "tests",
	"doc": "docs", "docs": "docs", "documentation": "docs",
	"fixture": "fixtures", "fixtures": "fixtures",
	"locale": "locale", "locales": "locale", "i18n": "locale", "l10n": "locale", "translations": "locale",
	"example": "examples", "examples": "examples", "samples": "examples",
}

// FileFields maps a file path named by a tool call to its kind and role. Only
// the extension, the base name's changelog convention and the last two
// directory names are examined; the path itself is never kept.
func FileFields(p string) []ContextValue {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	if p == "" {
		return []ContextValue{derived(FieldFileKind, AbsentNoPath), derived(FieldPathRole, AbsentNoPath)}
	}
	base := strings.ToLower(path.Base(p))
	kind := fileKinds[path.Ext(base)]
	if kind == "" {
		kind = "other"
	}
	role := "other"
	if changelogNames[strings.TrimSuffix(base, path.Ext(base))] {
		role = "changelog"
	} else {
		dirs := strings.Split(strings.Trim(path.Dir(p), "/"), "/")
		for i := len(dirs) - 1; i >= 0 && i >= len(dirs)-2; i-- {
			if r, ok := pathRoles[strings.ToLower(dirs[i])]; ok {
				role = r
				break
			}
		}
	}
	return []ContextValue{derived(FieldFileKind, kind), derived(FieldPathRole, role)}
}

// MCPMessageField classifies a JSON-RPC message by its envelope shape. An
// envelope with no method, error or result member proves none of them, and one
// carrying more than one of them claims two kinds at once; both are reported
// unparseable rather than labelled by whichever member is checked first.
func MCPMessageField(hasID bool, method string, hasError, hasResult bool) ContextValue {
	kinds := 0
	for _, present := range []bool{method != "", hasError, hasResult} {
		if present {
			kinds++
		}
	}
	switch {
	case kinds > 1:
		return derived(FieldMCPMessage, AbsentUnparseable)
	case method != "" && hasID:
		return derived(FieldMCPMessage, "request")
	case method != "":
		return derived(FieldMCPMessage, "notification")
	case hasError:
		return derived(FieldMCPMessage, "error")
	case hasResult:
		return derived(FieldMCPMessage, "result")
	}
	return derived(FieldMCPMessage, AbsentUnparseable)
}

// mediaTypeEssence returns the lowercased type/subtype before the first ';',
// or "" when that part is not a single type/subtype pair.
func mediaTypeEssence(header string) string {
	base, _, _ := strings.Cut(header, ";")
	base = strings.ToLower(strings.TrimSpace(base))
	typeName, subtype, ok := strings.Cut(base, "/")
	if !ok || typeName == "" || subtype == "" || strings.ContainsAny(subtype, "/ \t") || strings.ContainsAny(typeName, " \t") {
		return ""
	}
	return base
}

// MCPMethodField maps a JSON-RPC request method to a category.
func MCPMethodField(method string) ContextValue {
	switch method {
	case "":
		return derived(FieldMCPMethod, AbsentNotDeclared)
	case "tools/call":
		return derived(FieldMCPMethod, "tools_call")
	case "resources/read":
		return derived(FieldMCPMethod, "resources_read")
	case "prompts/get":
		return derived(FieldMCPMethod, "prompts_get")
	}
	return derived(FieldMCPMethod, "other")
}

// AbsentField returns an explicit absent value for a field.
func AbsentField(name, reason string) ContextValue {
	return derived(name, reason)
}
