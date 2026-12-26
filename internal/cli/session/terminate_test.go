// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/proxy"
)

func TestTerminateCmd_HappyPath(t *testing.T) {
	flags := stubServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertBearer(t, r)
		if r.Method != http.MethodPost {
			t.Errorf("method: %s", r.Method)
		}
		writeJSONResponse(w, http.StatusOK, proxy.SessionTerminateResult{
			Key: testKeyIdent, Terminated: true, PreviousTier: "hard",
			PreviousLevel: "critical", PreviousScore: 0.9,
			CEEStateCleared: true,
		})
	}))
	overrideClientFactory(t, flags)

	out, err := runCommand(terminateCmd(&rootFlags{}), testKeyIdent)
	if err != nil {
		t.Fatal(err)
	}
	// Warning line is non-negotiable and must state that task/exposure state stay.
	if !strings.Contains(out, "WARNING") {
		t.Errorf("expected WARNING line in output: %s", out)
	}
	wantContains := []string{"terminated", "previous_tier=hard", "cee_cleared=true", "cancellation requested", "task and exposure state were kept"}
	for _, w := range wantContains {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in: %s", w, out)
		}
	}
}

func TestRecoveryCommandHelp_TruthfulSemantics(t *testing.T) {
	resetLong := resetCmd(&rootFlags{}).Long
	if strings.Contains(resetLong, "use terminate when those must go too") {
		t.Errorf("reset help falsely claims terminate clears task/taint: %s", resetLong)
	}
	if !strings.Contains(resetLong, "keeps the current task and exposure/taint state") {
		t.Errorf("reset help missing task/exposure preservation note: %s", resetLong)
	}

	termLong := terminateCmd(&rootFlags{}).Long
	for _, forbidden := range []string{"Force a full tear-down", "task-scoped overrides are dropped"} {
		if strings.Contains(termLong, forbidden) {
			t.Errorf("terminate help contains false claim %q: %s", forbidden, termLong)
		}
	}
	if !strings.Contains(termLong, "keeps the current task, exposure/") {
		t.Errorf("terminate help missing task/exposure preservation note: %s", termLong)
	}

	release := releaseCmd(&rootFlags{})
	releaseLong := release.Long
	if !strings.Contains(releaseLong, "airlock tiers only") {
		t.Errorf("release help missing airlock-tiers-only note: %s", releaseLong)
	}
	toFlag := release.Flags().Lookup("to")
	if toFlag == nil {
		t.Fatal("release command missing --to flag")
	}
	if strings.Contains(toFlag.Usage, "fully release") {
		t.Errorf("release --to flag help still claims fully release: %s", toFlag.Usage)
	}
}

func TestTerminateCmd_InvocationRejected(t *testing.T) {
	flags := stubServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSONResponse(w, http.StatusBadRequest, map[string]string{"error": "invocation key"})
	}))
	overrideClientFactory(t, flags)

	_, err := runCommand(terminateCmd(&rootFlags{}), testKeyInvoc)
	if err == nil || !strings.Contains(err.Error(), "bad request") {
		t.Errorf("expected bad request, got %v", err)
	}
}

func TestTerminateCmd_JSON(t *testing.T) {
	flags := stubServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSONResponse(w, http.StatusOK, proxy.SessionTerminateResult{
			Key: testKeyIdent, Terminated: true,
		})
	}))
	overrideClientFactory(t, flags)

	out, err := runCommand(terminateCmd(&rootFlags{}), testKeyIdent, "--json")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "WARNING") {
		t.Fatalf("json output should not include warning banner: %s", out)
	}
	var parsed proxy.SessionTerminateResult
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !parsed.Terminated {
		t.Error("Terminated should be true")
	}
}

func TestTerminateCmd_NotFound(t *testing.T) {
	flags := stubServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "ghost", http.StatusNotFound)
	}))
	overrideClientFactory(t, flags)

	_, err := runCommand(terminateCmd(&rootFlags{}), testKeyIdent)
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("expected not found, got %v", err)
	}
}

func TestTerminateCmd_RateLimited(t *testing.T) {
	flags := stubServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "rate limit", http.StatusTooManyRequests)
	}))
	overrideClientFactory(t, flags)

	_, err := runCommand(terminateCmd(&rootFlags{}), testKeyIdent)
	if err == nil || !strings.Contains(err.Error(), "rate") {
		t.Errorf("expected rate limited error, got %v", err)
	}
}
