// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/reqpolicy"
	"github.com/luckyPipewrench/pipelock/internal/responseencoding"
)

type httpTaintBodyContext struct {
	req         *http.Request
	headers     http.Header
	hasTrailer  bool
	rawBody     []byte
	bodyPresent bool
	maxBytes    int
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

func buildHTTPTaintBodyContextWithIngress(cfg *config.Config, req, ingressReq *http.Request, body []byte) *httpTaintBodyContext {
	bodyCtx := buildHTTPTaintBodyContext(cfg, req, body)
	if bodyCtx != nil && hasRequestTrailers(ingressReq) {
		bodyCtx.hasTrailer = true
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
