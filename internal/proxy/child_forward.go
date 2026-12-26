// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"crypto/subtle"
	"net/http"

	"github.com/luckyPipewrench/pipelock/internal/edition"
)

type verifiedChildCredentialKey struct{}

// InterceptionCAPEM returns the public CA for an invocation-owned launcher.
func (p *Proxy) InterceptionCAPEM() []byte {
	if cache := p.certCachePtr.Load(); cache != nil {
		return cache.CAPEM()
	}
	return nil
}

// ChildForwardHandler is the authenticated data plane of an MCP child helper.
// The authorization value is generated once by the launcher. No local HTTP
// routes, including the proxy's control and metrics endpoints, are mounted.
func (p *Proxy) ChildForwardHandler(authorization string) http.Handler {
	forward := p.buildHandler(http.NotFoundHandler())
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect && (!r.URL.IsAbs() || r.URL.Host == "") {
			http.NotFound(w, r)
			return
		}
		values := r.Header.Values("Proxy-Authorization")
		if p.childForwardIdentity == nil || authorization == "" || len(values) != 1 ||
			subtle.ConstantTimeCompare([]byte(values[0]), []byte(authorization)) != 1 {
			w.Header().Set("Proxy-Authenticate", `Basic realm="Pipelock MCP child"`)
			http.Error(w, "child proxy authentication required", http.StatusProxyAuthRequired)
			return
		}
		r.Header.Del("Proxy-Authorization")
		r.Header.Del(edition.AgentHeader)
		// Record only the check on this request. The configured child
		// profile alone says nothing about possession of the credential.
		ctx := context.WithValue(r.Context(), verifiedChildCredentialKey{}, true)
		forward.ServeHTTP(w, r.WithContext(ctx))
	})
}
