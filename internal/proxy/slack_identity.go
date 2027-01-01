// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"crypto/sha256"
	"encoding/json"
	"mime"
	"net/http"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// Store one confirmed identity per session. A later startup replaces it.
type slackIdentityProof struct {
	owner      string
	credential [32]byte
	query      [32]byte
}

type slackIdentityStartup struct {
	state      *SessionState
	generation uint64
}

func (ic *InterceptContext) beginSlackIdentityStartup(r *http.Request) slackIdentityStartup {
	if r.URL == nil || r.URL.RawQuery != "" || requestHasBody(r) {
		return slackIdentityStartup{}
	}
	state, _ := ic.slackIdentityScope(r)
	if state == nil {
		return slackIdentityStartup{}
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	return slackIdentityStartup{state: state, generation: state.slackIdentityGeneration}
}

func (ic *InterceptContext) slackIdentityScope(r *http.Request) (*SessionState, string) {
	if r.URL == nil || r.URL.User != nil || r.URL.EscapedPath() != "/api/auth.test" || r.URL.ForceQuery ||
		!session.MatchesTransportHandshakeRoute(r.Method, r.URL.Scheme, transportHandshakeHost(r.URL), r.URL.EscapedPath(), "") ||
		ic.Proxy == nil || !ic.Proxy.stateIdentityConfigCurrent(ic.Config, ic.ActorAuth) {
		return nil, ""
	}
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 || len(auth[0]) <= len("Bearer ") || !strings.EqualFold(auth[0][:7], "Bearer ") || strings.ContainsAny(auth[0][7:], " \t\r\n") {
		return nil, ""
	}
	rec := ic.Recorder
	if ic.Proxy.taintRecorder != nil {
		rec = ic.Proxy.taintRecorder
	}
	state, _ := rec.(*SessionState)
	return state, auth[0][7:]
}

func (ic *InterceptContext) rememberSlackIdentity(r *http.Request, resp *http.Response, body []byte) {
	if r.URL.RawQuery != "" || requestHasBody(r) || resp.StatusCode != http.StatusOK {
		return
	}
	state, auth := ic.slackIdentityScope(r)
	if state == nil || state != ic.slackStartup.state {
		return
	}
	mediaType, _, err := mime.ParseMediaType(responseContentType(resp.Header))
	if err != nil || mediaType != "application/json" {
		return
	}
	var result struct {
		OK   bool   `json:"ok"`
		Team string `json:"team_id"`
	}
	if jsonscan.RejectNonCanonicalFields(body, &result) != nil || json.Unmarshal(body, &result) != nil || !result.OK || !strings.HasPrefix(result.Team, "T") || len(result.Team) < 2 {
		return
	}
	for _, c := range result.Team[1:] {
		uppercase := c >= 'A' && c <= 'Z'
		digit := c >= '0' && c <= '9'
		if !uppercase && !digit {
			return
		}
	}
	proof := &slackIdentityProof{
		owner:      sessionKeyFor(ic.Config, ic.Agent, ic.ClientIP, ic.ActorAuth),
		credential: sha256.Sum256([]byte(auth)),
		query:      sha256.Sum256([]byte("team_id=" + result.Team)),
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.slackIdentityGeneration == ic.slackStartup.generation {
		state.slackIdentity = proof
	}
}

// This confirms only the target and credential. Framing is checked separately
// so an HTTP/2 stream can prove it ended without sending a body.
func (ic *InterceptContext) confirmedSlackQuery(r *http.Request) bool {
	if r.URL == nil || r.URL.RawQuery == "" {
		return false
	}
	state, auth := ic.slackIdentityScope(r)
	if state == nil {
		return false
	}
	state.mu.Lock()
	proof := state.slackIdentity
	state.mu.Unlock()
	return proof != nil && proof.owner == sessionKeyFor(ic.Config, ic.Agent, ic.ClientIP, ic.ActorAuth) && proof.credential == sha256.Sum256([]byte(auth)) && proof.query == sha256.Sum256([]byte(r.URL.RawQuery))
}

func (ic *InterceptContext) evaluateInterceptRequestTaint(r *http.Request) taintDecision {
	return ic.evaluateInterceptRequestTaintWithBody(r, nil)
}

func (ic *InterceptContext) evaluateInterceptRequestTaintWithBody(r *http.Request, bodyCtx *httpTaintBodyContext) taintDecision {
	return classifyHTTPTaskTaintWithBody(ic.taintConfig, ic.taintRecorder, outboundRequestMethod(r), r.URL, requestHasBody(r), &ic.taintTask, ic.confirmedSlackQuery(r), bodyCtx)
}
