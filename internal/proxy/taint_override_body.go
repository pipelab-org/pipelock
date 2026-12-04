// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/reqpolicy"
	"github.com/luckyPipewrench/pipelock/internal/responseencoding"
)

type httpTaintBodyContext struct {
	req                       *http.Request
	headers                   http.Header
	hasTrailer                bool
	ingressRejectsFormHeaders bool
	rawBody                   []byte
	bodyPresent               bool
	maxBytes                  int
}

// Capture method-override and trailer declarations before hop-by-hop removal.
// Keep the request for trailers that become visible only after reading the body.
type httpTaintIngress struct {
	request           *http.Request
	rejectFormHeaders bool
}

func captureHTTPTaintIngress(r *http.Request) httpTaintIngress {
	_, hasFormOverrideHeader := r.Header["_method"]
	return httpTaintIngress{
		request:           r,
		rejectFormHeaders: hasFormOverrideHeader || reqpolicy.HasMethodOverride(r.Header) || hasRequestTrailers(r),
	}
}

type bodyReadFailure struct{ err error }

func (f bodyReadFailure) Read([]byte) (int, error) { return 0, f.err }

type multiReadCloser struct {
	io.Reader
	io.Closer
}

func taintBodyLimit(cfg *config.Config) int {
	if cfg != nil && cfg.RequestBodyScanning.MaxBodyBytes > 0 {
		return cfg.RequestBodyScanning.MaxBodyBytes
	}
	return defaultRequestPolicyMaxBodyBytes
}

func hasMCPHTTPEndpoints(cfg *config.Config) bool {
	return cfg != nil && cfg.Taint.Enabled && len(cfg.Taint.MCPHTTPEndpoints) > 0
}

func hasHTTPBodyTrustOverrides(cfg *config.Config) bool {
	return cfg != nil && slices.ContainsFunc(cfg.Taint.TrustOverrides, config.TaintTrustOverride.HasHTTPBodyConstraints)
}

func hasRequestTrailers(r *http.Request) bool {
	return r != nil && (len(r.Trailer) > 0 || len(r.Header.Values("Trailer")) > 0)
}

func buildHTTPTaintBodyContext(cfg *config.Config, r *http.Request, body []byte) *httpTaintBodyContext {
	if r == nil || (!hasHTTPBodyTrustOverrides(cfg) && !hasMCPHTTPEndpoints(cfg)) {
		return nil
	}
	limit := taintBodyLimit(cfg)
	if body == nil && r.Body != nil && r.Body != http.NoBody {
		body = retainedRequestBody(r, limit)
	}
	return &httpTaintBodyContext{
		req:         r,
		headers:     r.Header,
		hasTrailer:  hasRequestTrailers(r),
		rawBody:     body,
		bodyPresent: body != nil && (r.ContentLength < 0 || int64(len(body)) == r.ContentLength),
		maxBytes:    limit,
	}
}

func buildHTTPTaintBodyContextWithIngress(cfg *config.Config, req *http.Request, ingress httpTaintIngress, body []byte) *httpTaintBodyContext {
	bodyCtx := buildHTTPTaintBodyContext(cfg, req, body)
	if bodyCtx != nil {
		bodyCtx.hasTrailer = bodyCtx.hasTrailer || hasRequestTrailers(ingress.request)
		bodyCtx.ingressRejectsFormHeaders = ingress.rejectFormHeaders
	}
	return bodyCtx
}

// bufferRequestBodyForTaint reads and re-wraps r.Body up to limit bytes when no
// earlier scanner buffered it. Oversized bodies are restored without truncation
// and return nil so body-constrained overrides fail closed.
func bufferRequestBodyForTaint(r *http.Request, body *[]byte, limit int) []byte {
	if r == nil || limit <= 0 {
		return nil
	}
	if body != nil && *body != nil {
		return *body
	}
	if r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	origBody := r.Body
	raw, err := io.ReadAll(io.LimitReader(origBody, int64(limit)+1))
	if err != nil {
		r.Body = multiReadCloser{Reader: io.MultiReader(bytes.NewReader(raw), bodyReadFailure{err}), Closer: origBody}
		return nil
	}
	if len(raw) > limit || (r.ContentLength >= 0 && int64(len(raw)) != r.ContentLength) {
		r.Body = multiReadCloser{Reader: io.MultiReader(bytes.NewReader(raw), origBody), Closer: origBody}
		return nil
	}
	_ = origBody.Close()
	if body != nil {
		*body = raw
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	r.ContentLength = int64(len(raw))
	bodyCopy := raw
	r.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(bodyCopy)), nil
	}
	return raw
}

func taintOverrideBodyMatches(override config.TaintTrustOverride, ctx *httpTaintBodyContext) bool {
	if !override.HasHTTPBodyConstraints() {
		return true
	}
	if ctx == nil || !ctx.bodyPresent || ctx.hasTrailer ||
		len(ctx.rawBody) == 0 || len(ctx.rawBody) > ctx.maxBytes || reqpolicy.HasMethodOverride(ctx.headers) {
		return false
	}
	contentTypes := ctx.headers.Values(headerContentType)
	if len(contentTypes) != 1 {
		return false
	}
	if override.FormFields != nil {
		return taintOverrideFormBodyMatches(override, ctx, contentTypes[0])
	}
	mediaType, params, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return false
	}
	if cs := strings.TrimSpace(params["charset"]); cs != "" && !strings.EqualFold(cs, "utf-8") {
		return false
	}
	decoded, ok := decodeHTTPTaintOverrideBody(ctx)
	if !ok {
		return false
	}
	if override.GraphQL != nil && !taintOverrideGraphQLMatches(override.GraphQL, decoded) {
		return false
	}
	if override.JSONFields != nil && (len(override.JSONFields) == 0 || !taintOverrideJSONFieldsMatch(override.JSONFields, decoded)) {
		return false
	}
	return true
}

func taintOverrideFormBodyMatches(override config.TaintTrustOverride, ctx *httpTaintBodyContext, contentType string) bool {
	_, hasFormOverrideHeader := ctx.headers["_method"]
	if len(override.FormFields) == 0 || override.GraphQL != nil || override.JSONFields != nil ||
		ctx.req == nil || ctx.req.URL == nil || ctx.req.URL.RawQuery != "" ||
		ctx.ingressRejectsFormHeaders || hasFormOverrideHeader ||
		!taintOverrideFormContentType(contentType) {
		return false
	}
	decoded, ok := decodeHTTPTaintOverrideBody(ctx)
	return ok && taintOverrideFormFieldsMatch(override.FormFields, string(decoded))
}

func taintOverrideFormContentType(header string) bool {
	if hasAmbiguousCharsetParam(header) {
		return false
	}
	mediaType, params, err := mime.ParseMediaType(header)
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return false
	}
	charset, hasCharset := params["charset"]
	return !hasCharset || strings.EqualFold(charset, "utf-8")
}

// formMethodOverrideField is the body field that Rack, Symfony and Laravel
// read to tunnel a different effective method through a form POST.
const formMethodOverrideField = "_method"

var (
	formKeyNameMangler   = strings.NewReplacer(" ", "_", ".", "_")
	formKeySuffixMangler = strings.NewReplacer(" ", "_", ".", "_", "[", "_")
)

// formKeyAlias approximates the top-level name a lenient form parser gives a
// key. PHP drops leading spaces, turns spaces and dots in the name into "_",
// builds an array from "name[...]" and turns an unmatched "[" into "_". It
// also reads names as C strings, so callers reject a decoded NUL first. A
// distinct body key with a pinned field's alias could replace that field's
// value upstream after Pipelock checked the exact key.
func formKeyAlias(key string) string {
	key = strings.TrimLeft(key, " ")
	base, rest := key, ""
	if i := strings.IndexByte(key, '['); i >= 0 {
		base, rest = key[:i], key[i:]
		if !strings.Contains(rest, "]") {
			rest = "_" + formKeySuffixMangler.Replace(rest[1:])
		}
	}
	return jsonscan.FoldKey(formKeyNameMangler.Replace(base) + rest)
}

// formAliasCollides reports whether alias names target itself or nests below it.
func formAliasCollides(alias, target string) bool {
	return alias == target || strings.HasPrefix(alias, target+"[")
}

func taintOverrideFormFieldsMatch(fields map[string][]string, body string) bool {
	if strings.Contains(body, ";") {
		return false
	}
	pinnedAliases := make(map[string]string, len(fields))
	for pinned := range fields {
		pinnedAliases[pinned] = formKeyAlias(pinned)
	}
	methodAlias := formKeyAlias(formMethodOverrideField)
	seen := make(map[string]struct{}, len(fields))
	matched := 0
	for pair := range strings.SplitSeq(body, "&") {
		rawKey, rawValue, ok := strings.Cut(pair, "=")
		if !ok || rawKey == "" {
			return false
		}
		key, err := url.QueryUnescape(rawKey)
		if err != nil || !utf8.ValidString(key) || strings.IndexByte(key, 0) >= 0 {
			return false
		}
		folded := jsonscan.FoldKey(key)
		if _, duplicate := seen[folded]; duplicate {
			return false
		}
		seen[folded] = struct{}{}
		alias := formKeyAlias(key)
		if formAliasCollides(alias, methodAlias) {
			return false
		}
		for pinned, pinnedAlias := range pinnedAliases {
			if key != pinned && formAliasCollides(alias, pinnedAlias) {
				return false
			}
		}

		value, err := url.QueryUnescape(rawValue)
		if err != nil || !utf8.ValidString(value) {
			return false
		}
		if allowed, pinned := fields[key]; pinned {
			if !slices.Contains(allowed, value) {
				return false
			}
			matched++
		}
	}
	return matched == len(fields)
}

func decodeHTTPTaintOverrideBody(ctx *httpTaintBodyContext) ([]byte, bool) {
	if ctx == nil {
		return nil, false
	}
	coding, err := responseencoding.ParseRequestCoding(ctx.headers.Values("Content-Encoding"))
	if err != nil {
		return nil, false
	}
	if coding == "" {
		return ctx.rawBody, true
	}
	decoded, err := responseencoding.ReadDecoded(coding, ctx.rawBody, ctx.maxBytes)
	if err != nil || len(decoded) > ctx.maxBytes {
		return nil, false
	}
	return decoded, true
}

func taintOverrideGraphQLMatches(pred *config.TaintTrustOverrideGraphQL, body []byte) bool {
	if pred == nil || len(pred.OperationTypes) == 0 {
		return false
	}
	if err := jsonscan.ValidateKeys(body, jsonscan.MaxDecoderNestingDepth); err != nil {
		return false
	}
	ops, parseOK, opaque := reqpolicy.ExtractGraphQL(body)
	if !parseOK || opaque || len(ops) == 0 {
		return false
	}
	allowed := make(map[string]struct{}, len(pred.OperationTypes))
	for _, opType := range pred.OperationTypes {
		allowed[strings.ToLower(strings.TrimSpace(opType))] = struct{}{}
	}
	for _, op := range ops {
		if _, ok := allowed[op.Kind]; !ok {
			return false
		}
	}
	return true
}

func taintOverrideJSONFieldsMatch(fields map[string][]string, body []byte) bool {
	if err := jsonscan.ValidateKeys(body, jsonscan.MaxDecoderNestingDepth); err != nil {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return false
	}
	for field, allowedValues := range fields {
		if len(allowedValues) == 0 || jsonscan.HasKeyAlias(obj, field) {
			return false
		}
		rawVal, exists := obj[field]
		if !exists {
			return false
		}
		strVal, isStr := rawVal.(string)
		if !isStr || !slices.Contains(allowedValues, strVal) {
			return false
		}
	}
	return true
}
