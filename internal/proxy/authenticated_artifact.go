// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	domrules "github.com/luckyPipewrench/pipelock/internal/rules"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

type authenticatedArtifactResponse struct {
	body []byte
}

func matchingAuthenticatedArtifact(req *http.Request, entries []config.AuthenticatedArtifactEntry) (config.AuthenticatedArtifactEntry, bool) {
	if req == nil || req.Method != http.MethodGet || req.URL == nil || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.RawQuery != "" || req.URL.Fragment != "" || (req.URL.Port() != "" && req.URL.Port() != "443") {
		return config.AuthenticatedArtifactEntry{}, false
	}
	for _, entry := range entries {
		if strings.EqualFold(req.URL.Hostname(), entry.Host) && req.URL.EscapedPath() == entry.Path {
			return entry, true
		}
	}
	return config.AuthenticatedArtifactEntry{}, false
}

// authenticatedArtifactTransport admits the signature request as a child of
// the original upstream action.
func (p *Proxy) authenticatedArtifactTransport(rt http.RoundTripper, cfg *config.Config, parent receipt.EmitOpts) http.RoundTripper {
	if p == nil || !p.receiptEffects.enabled {
		return rt
	}
	gated, ok := rt.(fetchReceiptTransport)
	if !ok {
		gated = fetchReceiptTransport{base: rt}
	}
	return artifactReceiptTransport{gated, p, cfg, parent}
}

type artifactReceiptTransport struct {
	transport fetchReceiptTransport
	proxy     *Proxy
	cfg       *config.Config
	parent    receipt.EmitOpts
}

func (t artifactReceiptTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	opts := receipt.EmitOpts{
		ActionID: receipt.NewActionID(), ParentActionID: t.parent.ActionID,
		Verdict: config.ActionAllow, Transport: t.parent.Transport, Method: req.Method,
		Target: req.URL.String(), RequestID: t.parent.RequestID, Agent: t.parent.Agent,
	}
	req, _ = t.proxy.startFetchReceiptEffects(req, t.cfg, opts)
	return t.transport.RoundTrip(req)
}

// verifyAuthenticatedArtifact releases only exact operator-configured rule
// artifacts which the proxy itself has verified against the embedded keyring
// and any operator ML-DSA pin on that official signer.
func verifyAuthenticatedArtifact(ctx context.Context, req *http.Request, resp *http.Response, rt http.RoundTripper, verificationTimeout time.Duration, policy authenticatedArtifactPolicy) (*authenticatedArtifactResponse, error) {
	entry, ok := matchingAuthenticatedArtifact(req, policy.entries)
	if !ok {
		return nil, nil
	}
	verifyCtx, cancel := context.WithTimeout(ctx, verificationTimeout)
	defer cancel()
	if rt == nil {
		rt = http.DefaultTransport
	}
	if resp == nil || resp.Request == nil || resp.Request.URL == nil || resp.Request.URL.String() != req.URL.String() {
		return nil, fmt.Errorf("authenticated artifact refused: redirect")
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("authenticated artifact refused: upstream status %d", resp.StatusCode)
	}
	body, err := readAuthenticatedArtifactBody(verifyCtx, resp.Body, domrules.MaxBundleFileSize+1)
	if err != nil {
		return nil, fmt.Errorf("authenticated artifact read: %w", err)
	}
	if len(body) > domrules.MaxBundleFileSize {
		return nil, fmt.Errorf("authenticated artifact refused: bundle exceeds %d bytes", domrules.MaxBundleFileSize)
	}
	sigData, err := fetchAuthenticatedArtifactSidecar(verifyCtx, req, rt, signing.SigExtension, 4096)
	if err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigData)))
	if err != nil {
		return nil, fmt.Errorf("authenticated artifact signature decode: %w", err)
	}
	result, err := domrules.VerifyBundleSignatureBytes(body, sig, func() ([]byte, error) {
		return fetchAuthenticatedArtifactSidecar(verifyCtx, req, rt, domrules.MLDSASignatureSuffix, pqsig.MaxFileBytes)
	}, domrules.DefaultTrustPolicy(policy.trustedKeys))
	if err != nil {
		return nil, fmt.Errorf("authenticated artifact signature verification: %w", err)
	}
	if result.Tier != domrules.TrustTierOfficial {
		return nil, fmt.Errorf("authenticated artifact signature verification: signer is not official")
	}
	bundle, err := domrules.ParseBundle(body)
	if err != nil {
		return nil, fmt.Errorf("authenticated artifact parse: %w", err)
	}
	if bundle.Name != entry.BundleName {
		return nil, fmt.Errorf("authenticated artifact identity mismatch: got %q, want %q", bundle.Name, entry.BundleName)
	}
	if err := resp.Body.Close(); err != nil {
		return nil, fmt.Errorf("authenticated artifact close upstream body: %w", err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return &authenticatedArtifactResponse{body: body}, nil
}

type authenticatedArtifactPolicy struct {
	entries     []config.AuthenticatedArtifactEntry
	trustedKeys []config.TrustedKey
}

// authenticatedArtifactPolicyFor disables artifact exemptions when the operator
// has removed the embedded rules keyring. Normal response scanning still runs.
// Configured trusted_keys are forwarded so an operator ML-DSA pin on an
// embedded official signer applies here too; third-party signers are still
// refused because verifyAuthenticatedArtifact requires TrustTierOfficial.
func authenticatedArtifactPolicyFor(cfg *config.Config) authenticatedArtifactPolicy {
	if !cfg.Rules.TrustEmbeddedKeys {
		return authenticatedArtifactPolicy{}
	}
	return authenticatedArtifactPolicy{
		entries:     cfg.ResponseScanning.AuthenticatedArtifacts,
		trustedKeys: cfg.Rules.TrustedKeys,
	}
}

func fetchAuthenticatedArtifactSidecar(ctx context.Context, req *http.Request, rt http.RoundTripper, suffix string, limit int64) ([]byte, error) {
	sigURL := *req.URL
	sigURL.RawPath = sigURL.EscapedPath() + suffix
	sigURL.Path += suffix
	sigReq := req.Clone(ctx)
	sigReq.URL, sigReq.RequestURI, sigReq.Body, sigReq.GetBody = &sigURL, "", nil, nil
	sigReq.Host = ""
	sigReq.Header = make(http.Header)
	sigResp, err := rt.RoundTrip(sigReq)
	if err != nil {
		return nil, fmt.Errorf("authenticated artifact signature fetch: %w", err)
	}
	defer func() { _ = sigResp.Body.Close() }()
	if sigResp.Request == nil || sigResp.Request.URL == nil || sigResp.Request.URL.String() != sigURL.String() || sigResp.StatusCode < http.StatusOK || sigResp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("authenticated artifact refused: signature redirect or status %d", sigResp.StatusCode)
	}
	data, err := readAuthenticatedArtifactBody(ctx, sigResp.Body, limit+1)
	if err != nil {
		return nil, fmt.Errorf("authenticated artifact signature read: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("authenticated artifact refused: signature exceeds %d bytes", limit)
	}
	return data, nil
}

func readAuthenticatedArtifactBody(ctx context.Context, body io.ReadCloser, limit int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stopClose := context.AfterFunc(ctx, func() { _ = body.Close() })
	defer stopClose()
	data, err := io.ReadAll(io.LimitReader(body, limit))
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	return data, err
}
