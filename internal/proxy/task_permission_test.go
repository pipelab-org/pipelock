// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/hitl"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/responseencoding"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestForwardTaskPermissionChecksEffectiveRequestAfterHostileExposure(t *testing.T) {
	const actor = "bound-worker"
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		_, _ = w.Write([]byte("ready"))
	}))
	defer upstream.Close()
	_, p, stop := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
		cfg.SessionProfiling.Enabled = true
		cfg.KillSwitch.APIToken = "operator-test-token"
		cfg.Agents = map[string]config.AgentProfile{actor: {}}
	})
	defer stop()
	p.approver = nil
	installForwardTestDialer(p, upstream.Listener.Addr().String())
	const target = "http://peer.vendor.example/update"
	request := func(method, destination, body string) *http.Request {
		return httptest.NewRequestWithContext(edition.WithAgentOverride(t.Context(), actor), method, destination, strings.NewReader(body))
	}
	forward := func(method, destination, body string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		p.handleForwardHTTP(w, request(method, destination, body))
		return w
	}
	if w := forward(http.MethodPost, target, "ready"); w.Code != http.StatusOK || upstreamCalls.Load() != 1 {
		t.Fatalf("clean POST: status=%d deliveries=%d body=%s", w.Code, upstreamCalls.Load(), w.Body)
	}

	probe := request(http.MethodPost, target, "ready")
	_, id := p.resolveAgentFromRequest(probe)
	if id.Auth != envelope.ActorAuthBound {
		t.Fatalf("fixture resolved actor as %s, want bound", id.Auth)
	}
	clientIP, _ := requestMeta(probe)
	key := responseTaintSessionKey(p.cfgPtr.Load(), id.Name, clientIP, id.Auth)
	rec := p.sessionMgrPtr.Load().SessionByKey(key)
	if rec == nil {
		t.Fatal("missing live actor recorder")
	}
	observeHTTPResponseFindings(rec, p.cfgPtr.Load(), "http://status.vendor.example/source", "text/plain", "forward_response", []session.HostileFindingKind{session.FindingInspectionIncomplete})
	deniedW := forward(http.MethodPost, target, "ready")
	hint := session.TaintApprovalUnavailableHintFor(session.ActionClassPublish, session.TaintRemedyOperatorGrant)
	if deniedW.Code != http.StatusForbidden || upstreamCalls.Load() != 1 || !strings.Contains(deniedW.Body.String(), "task_approval_unavailable") || deniedW.Header().Get("X-Pipelock-Hint") != hint || !strings.Contains(deniedW.Body.String(), hint) {
		t.Fatalf("outside-task POST: status=%d deliveries=%d hint=%q body=%s", deniedW.Code, upstreamCalls.Load(), deniedW.Header().Get("X-Pipelock-Hint"), deniedW.Body)
	}
	responseencoding.RequestIdentity(probe.Header)
	action := forwardRequestTaskAction(probe, []byte("ready"))
	payload, err := json.Marshal(taskRequest{TaskID: rec.TaskSnapshot().CurrentTaskID, Permission: &session.TaskPermission{
		Action: action, ExpiresAt: time.Now().Add(time.Hour),
	}})
	if err != nil {
		t.Fatal(err)
	}
	task := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/sessions/"+url.PathEscape(key)+"/task", bytes.NewReader(payload))
	task.Header.Set("Authorization", "Bearer "+p.cfgPtr.Load().KillSwitch.APIToken)
	w := httptest.NewRecorder()
	p.SessionAPI().HandleTask(w, task)
	if w.Code != http.StatusNoContent {
		t.Fatalf("grant status=%d body=%s", w.Code, w.Body)
	}
	if w := forward(http.MethodPost, target, "ready"); w.Code != http.StatusOK || upstreamCalls.Load() != 2 {
		t.Fatalf("granted POST: status=%d deliveries=%d body=%s", w.Code, upstreamCalls.Load(), w.Body)
	}
	for _, mismatch := range []struct{ method, destination, body string }{
		{http.MethodPost, target, "changed"},
		{http.MethodPost, target + "/other", "ready"},
		{http.MethodPut, target, "ready"},
	} {
		if w := forward(mismatch.method, mismatch.destination, mismatch.body); w.Code != http.StatusForbidden || upstreamCalls.Load() != 2 {
			t.Fatalf("changed action: status=%d deliveries=%d body=%s", w.Code, upstreamCalls.Load(), w.Body)
		}
	}
}

// GET remains allowed after hostile exposure. A low-entropy query value outside
// existing DLP and entropy coverage can leave the proxy.
func TestGETRemainsAllowedAfterHostileExposureLowEntropyQueryCanLeaveProxy(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Query().Get("color") == "blue" {
			hits.Add(1)
		}
		_, _ = w.Write([]byte("ready"))
	}))
	defer upstream.Close()
	_, p, stop := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
		cfg.SessionProfiling.Enabled = true
	})
	defer stop()
	installForwardTestDialer(p, upstream.Listener.Addr().String())
	const target = "http://peer.vendor.example/colors?color=blue"
	for _, mode := range []string{"forward", "fetch"} {
		t.Run(mode, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
			if mode == "fetch" {
				req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+url.QueryEscape(target), nil)
			}
			_, id := p.resolveAgentFromRequest(req)
			ip, _ := requestMeta(req)
			key := responseTaintSessionKey(p.cfgPtr.Load(), firstNonEmptyString(id.Name, agentAnonymous), ip, id.Auth)
			rec := p.sessionMgrPtr.Load().GetOrCreate(key)
			observeHTTPResponseFindings(rec, p.cfgPtr.Load(), "http://status.vendor.example/source", "text/plain", "forward_response", []session.HostileFindingKind{session.FindingInspectionIncomplete})
			before := hits.Load()
			w := httptest.NewRecorder()
			if mode == "fetch" {
				p.handleFetch(w, req)
			} else {
				p.handleForwardHTTP(w, req)
			}
			if w.Code != http.StatusOK || hits.Load() != before+1 {
				t.Fatalf("GET status=%d deliveries=%d body=%s", w.Code, hits.Load()-before, w.Body)
			}
		})
	}
}

func TestTaskPermissionAPIRequiresVerifiedSubjectAndCurrentGeneration(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	sm := NewSessionManager(&cfg.SessionProfiling, nil, nil)
	t.Cleanup(sm.Close)
	var manager atomic.Pointer[SessionManager]
	manager.Store(sm)
	const key = "mcp-stdio-42"
	const operatorToken = "local-test-operator"
	handler := NewSessionAPIHandler(SessionAPIOptions{SessionMgrPtr: &manager, APIToken: operatorToken})
	sess := sm.GetOrCreate(key)
	taskID := sess.TaskSnapshot().CurrentTaskID
	action := session.TaskAction{
		Method: "tools/call", Destination: "verified-server", Tool: "write_file",
		Digest: strings.Repeat("a", 64),
	}
	grant := taskRequest{TaskID: taskID, Permission: &session.TaskPermission{Action: action, ExpiresAt: time.Now().Add(time.Hour)}}
	apply := func(token string, data taskRequest) int {
		t.Helper()
		body, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/sessions/"+key+"/task", bytes.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		handler.HandleTask(w, req)
		return w.Code
	}
	if code := apply(operatorToken, grant); code != http.StatusBadRequest {
		t.Fatalf("unbound session grant status = %d", code)
	}
	sess.BindTaskSubject(key)
	sess.ObserveRisk(session.ClassifyMCPResponseFindings("mcp_response", true, []session.HostileFindingKind{session.FindingDLP}))
	if code := apply("", grant); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated grant status = %d", code)
	}
	if code := apply(operatorToken, grant); code != http.StatusNoContent {
		t.Fatalf("grant status = %d", code)
	}

	for _, tc := range []struct {
		name    string
		subject string
		change  func(*session.TaskAction)
		want    bool
	}{
		{name: "exact", subject: key, want: true},
		{name: "anonymous"},
		{name: "different_actor", subject: "other"},
		{name: "different_method", subject: key, change: func(a *session.TaskAction) { a.Method = "tools/list" }},
		{name: "different_destination", subject: key, change: func(a *session.TaskAction) { a.Destination = "other-server" }},
		{name: "case_sensitive_tool", subject: key, change: func(a *session.TaskAction) { a.Tool = "Write_file" }},
		{name: "different_target_or_arguments", subject: key, change: func(a *session.TaskAction) { a.Digest = strings.Repeat("b", 64) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookup := action
			if tc.change != nil {
				tc.change(&lookup)
			}
			risk, task, matched := sess.TaskPolicySnapshot(tc.subject, lookup)
			if matched != tc.want || risk.Level != session.TaintExternalHostile || task.CurrentTaskID != taskID {
				t.Fatalf("matched=%t risk=%s task=%s, want %t with original hostile task", matched, risk.Level, task.CurrentTaskID, tc.want)
			}
		})
	}

	sess.mu.Lock()
	sess.taskPermissions[0].ExpiresAt = time.Now().Add(-time.Second)
	sess.mu.Unlock()
	if _, _, matched := sess.TaskPolicySnapshot(key, action); matched {
		t.Fatal("expired permission matched")
	}
	if code := apply(operatorToken, grant); code != http.StatusNoContent {
		t.Fatalf("replacement grant status = %d", code)
	}
	sess.BeginNewTask("new task")
	if _, _, matched := sess.TaskPolicySnapshot(key, action); matched {
		t.Fatal("rotated task inherited a permission")
	}
	if code := apply(operatorToken, grant); code != http.StatusConflict {
		t.Fatalf("stale grant install status = %d", code)
	}
	if other := sm.GetOrCreate("mcp-stdio-43"); other != nil {
		other.BindTaskSubject(key)
		if _, _, matched := other.TaskPolicySnapshot(key, action); matched {
			t.Fatal("different session inherited a permission")
		}
	}
}

func TestTaskPermissionAPIRejectsInvalidGrantsWithoutChangingTask(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	sm := NewSessionManager(&cfg.SessionProfiling, nil, nil)
	t.Cleanup(sm.Close)
	var manager atomic.Pointer[SessionManager]
	manager.Store(sm)
	const key = "verified-session"
	const token = "test-operator"
	const taskPath = "/api/v1/sessions/" + key + "/task"
	handler := NewSessionAPIHandler(SessionAPIOptions{SessionMgrPtr: &manager, APIToken: token})
	sess := sm.GetOrCreate(key)
	sess.BindTaskSubject(key)
	sess.ObserveRisk(session.ClassifyMCPResponseFindings("mcp_response", true, []session.HostileFindingKind{session.FindingDLP}))
	taskID := sess.TaskSnapshot().CurrentTaskID
	action := session.TaskAction{Method: http.MethodPost, Destination: "http://peer.vendor.example/update", Digest: strings.Repeat("a", 64)}
	valid := session.TaskPermission{Action: action, ExpiresAt: time.Now().Add(time.Hour)}
	other := valid
	other.Action.Destination = "http://peer.vendor.example/notes"
	if err := sess.installTaskPermission(taskID, other); err != nil {
		t.Fatalf("seeding unrelated permission: %v", err)
	}
	storedPermissions := func() []session.TaskPermission {
		sess.mu.Lock()
		defer sess.mu.Unlock()
		return slices.Clone(sess.taskPermissions)
	}

	grantBody := func(t *testing.T, req taskRequest) string {
		t.Helper()
		body, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	withoutDigest := valid
	withoutDigest.Action.Digest = ""
	expired := valid
	expired.ExpiresAt = time.Now().Add(-time.Hour)
	for _, tc := range []struct {
		name, path, token, body, reason string
		status                          int
	}{
		{"wrong_token", taskPath, "other-operator", grantBody(t, taskRequest{TaskID: taskID, Permission: &valid}), "unauthorized", http.StatusUnauthorized},
		{"bad_json", taskPath, token, `{"permission":[]}`, "invalid JSON body", http.StatusBadRequest},
		{"task_id_without_permission", taskPath, token, grantBody(t, taskRequest{TaskID: taskID}), "task_id requires a permission", http.StatusBadRequest},
		{"grant_cannot_relabel", taskPath, token, grantBody(t, taskRequest{TaskID: taskID, Label: "replacement", Permission: &valid}), "a permission does not rotate or relabel the task", http.StatusBadRequest},
		{"session_missing", "/api/v1/sessions/missing/task", token, grantBody(t, taskRequest{TaskID: taskID, Permission: &valid}), "session not found", http.StatusNotFound},
		{"generation_missing", taskPath, token, grantBody(t, taskRequest{Permission: &valid}), "task generation does not match the current task", http.StatusConflict},
		{"digest_missing", taskPath, token, grantBody(t, taskRequest{TaskID: taskID, Permission: &withoutDigest}), "task permission requires an exact action and a future expiry", http.StatusBadRequest},
		{"expiry_in_past", taskPath, token, grantBody(t, taskRequest{TaskID: taskID, Permission: &expired}), "task permission requires an exact action and a future expiry", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := storedPermissions()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer "+tc.token)
			w := httptest.NewRecorder()
			handler.HandleTask(w, req)
			if w.Code != tc.status || strings.TrimSpace(w.Body.String()) != tc.reason {
				t.Errorf("status=%d body=%q, want %d with %q", w.Code, w.Body, tc.status, tc.reason)
			}
			if after := storedPermissions(); !slices.Equal(before, after) {
				t.Errorf("rejected request changed stored permissions: before=%+v after=%+v", before, after)
			}
			risk, current, matched := sess.TaskPolicySnapshot(key, action)
			if risk.Level != session.TaintExternalHostile || current.CurrentTaskID != taskID || matched {
				t.Errorf("rejected grant changed session: risk=%s task=%q matched=%t", risk.Level, current.CurrentTaskID, matched)
			}
		})
	}
}

func TestTaskPermissionCapacityAllowsReplacementAndPrunesExpiry(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	sm := NewSessionManager(&cfg.SessionProfiling, nil, nil)
	t.Cleanup(sm.Close)
	const subject = "bound-worker"
	sess := sm.GetOrCreate(subject)
	sess.BindTaskSubject(subject)
	sess.BindTaskSubject("different-worker")
	task := sess.TaskSnapshot()
	expires := time.Now().Add(time.Hour)

	grant := func(action int) session.TaskPermission {
		return session.TaskPermission{
			Action: session.TaskAction{
				Method: http.MethodPost, Destination: "http://peer.vendor.example/update", Digest: fmt.Sprintf("%064x", action),
			},
			ExpiresAt: expires,
		}
	}
	for index := range maxTaskPermissions {
		if err := sess.installTaskPermission(task.CurrentTaskID, grant(index)); err != nil {
			t.Fatalf("installing permission %d: %v", index, err)
		}
	}
	extra := grant(maxTaskPermissions)
	if err := sess.installTaskPermission(task.CurrentTaskID, extra); !errors.Is(err, errTaskPermissionCount) {
		t.Fatalf("installing beyond capacity: %v, want permission limit error", err)
	}
	if _, _, ok := sess.TaskPolicySnapshot(subject, extra.Action); ok {
		t.Fatal("over-capacity grant became active")
	}
	first := grant(0)
	first.ExpiresAt = expires.Add(time.Hour)
	if err := sess.installTaskPermission(task.CurrentTaskID, first); err != nil {
		t.Fatalf("replacing a grant at capacity: %v", err)
	}
	if _, _, ok := sess.TaskPolicySnapshot("different-worker", first.Action); ok {
		t.Fatal("rebinding the recorder gave a different worker the grant")
	}
	if _, _, ok := sess.TaskPolicySnapshot(subject, first.Action); !ok {
		t.Fatal("replacement grant did not remain active for the original worker")
	}

	sess.mu.Lock()
	count := len(sess.taskPermissions)
	index := slices.IndexFunc(sess.taskPermissions, func(p session.TaskPermission) bool { return p.Action == first.Action })
	if count != maxTaskPermissions || index < 0 {
		sess.mu.Unlock()
		t.Fatalf("replacement index=%d count=%d, want the same action and %d permissions", index, count, maxTaskPermissions)
	}
	if storedExpiry := sess.taskPermissions[index].ExpiresAt; !storedExpiry.Equal(first.ExpiresAt) {
		sess.mu.Unlock()
		t.Fatalf("replacement expiry=%v, want %v", storedExpiry, first.ExpiresAt)
	}
	sess.taskPermissions[index].ExpiresAt = time.Now().Add(-time.Hour)
	sess.mu.Unlock()
	if _, _, ok := sess.TaskPolicySnapshot(subject, first.Action); ok {
		t.Fatal("replacement action remained active after its stored entry was expired")
	}
	if err := sess.installTaskPermission(task.CurrentTaskID, extra); err != nil {
		t.Fatalf("install after expiry: %v", err)
	}
	if _, _, ok := sess.TaskPolicySnapshot(subject, extra.Action); !ok {
		t.Fatal("new grant did not occupy the expired grant's slot")
	}
}

type taskPromptWriter func([]byte) (int, error)

func (w taskPromptWriter) Write(p []byte) (int, error) { return w(p) }

type taskRequestReader func([]byte) (int, error)

func (r taskRequestReader) Read(p []byte) (int, error) { return r(p) }

func TestForwardTaskPermissionApprovalOutcomes(t *testing.T) {
	t.Parallel()
	const actor = "bound-worker"
	const target = "http://peer.vendor.example/update"
	const payload = "ready"
	for _, tc := range []struct {
		name, answer, reason string
		noChannel, nonTTY    bool
		timeout, rotate      bool
		badBody, trailer     bool
		wantCalls            int32
	}{
		{name: "unavailable", noChannel: true, reason: "task_approval_unavailable"},
		{name: "non_terminal", nonTTY: true, reason: "task_approval_unavailable"},
		{name: "declined", answer: "n\n", reason: "task_approval_denied"},
		{name: "timed_out", timeout: true, reason: "task_approval_timeout"},
		{name: "input_lost", reason: "task_approval_input_lost"},
		{name: "unconfirmed", answer: "y\n", reason: "task_approval_unconfirmed"},
		{name: "confirmed", wantCalls: 1},
		{name: "rotated_during_confirmation", rotate: true, reason: session.TaskApprovalStale},
		{name: "unreadable_body", badBody: true, reason: "task_action_unavailable"},
		{name: "unbound_trailer", trailer: true, reason: "task_action_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != payload || r.ContentLength != int64(len(payload)) {
					t.Errorf("upstream request body = %q, length = %d, error = %v", body, r.ContentLength, err)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(upstream.Close)
			_, p, stop := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
				cfg.SessionProfiling.Enabled = true
				cfg.RequestBodyScanning.Enabled = false
				cfg.KillSwitch.APIToken = "test-operator"
				cfg.Agents = map[string]config.AgentProfile{actor: {}}
			})
			t.Cleanup(stop)
			installForwardTestDialer(p, upstream.Listener.Addr().String())

			req := httptest.NewRequestWithContext(edition.WithAgentOverride(t.Context(), actor), http.MethodPost, target, strings.NewReader(payload))
			_, id := p.resolveAgentFromRequest(req)
			clientIP, _ := requestMeta(req)
			cfg := p.cfgPtr.Load()
			rec := p.sessionMgrPtr.Load().GetOrCreate(responseTaintSessionKey(cfg, id.Name, clientIP, id.Auth))
			observeHTTPResponseFindings(rec, cfg, "http://status.vendor.example/source", "text/plain", "forward_response", []session.HostileFindingKind{session.FindingInspectionIncomplete})
			if tc.badBody {
				req.Body = io.NopCloser(taskRequestReader(func([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }))
			}
			if tc.trailer {
				req.Trailer = http.Header{"X-Summary": {"ready"}}
			}

			p.approver = nil
			if !tc.noChannel {
				var input io.Reader = strings.NewReader(tc.answer)
				output := io.Discard
				if tc.timeout || tc.rotate || tc.wantCalls == 1 {
					r, w := io.Pipe()
					t.Cleanup(func() {
						_ = w.Close()
						_ = r.Close()
					})
					input = r
					if !tc.timeout {
						output = taskPromptWriter(func(p []byte) (int, error) {
							if _, text, found := strings.Cut(string(p), "enter y "); found {
								challenge, _, _ := strings.Cut(text, ".")
								if tc.rotate {
									rec.BeginNewTask("rotated during approval")
								}
								_, err := io.WriteString(w, "y "+challenge+"\n")
								return len(p), err
							}
							return len(p), nil
						})
					}
				}
				p.approver = hitl.New(1, hitl.WithTerminal(!tc.nonTTY), hitl.WithInput(input), hitl.WithOutput(output))
				t.Cleanup(p.approver.Close)
			}

			var receipts *receiptProxyHelper
			if tc.name == "declined" {
				receipts = newReceiptProxyHelper(t)
				t.Cleanup(func() { _ = receipts.rec.Close() })
				p.receiptEmitterPtr.Store(receipts.emitter)
			}
			w := httptest.NewRecorder()
			p.handleForwardHTTP(w, req)
			wantStatus := http.StatusForbidden
			if tc.wantCalls == 1 {
				wantStatus = http.StatusNoContent
			}
			if w.Code != wantStatus || calls.Load() != tc.wantCalls || !strings.Contains(w.Body.String(), tc.reason) {
				t.Fatalf("status=%d upstream calls=%d body=%q, want status=%d calls=%d reason=%q",
					w.Code, calls.Load(), w.Body, wantStatus, tc.wantCalls, tc.reason)
			}
			if receipts != nil {
				if !strings.Contains(w.Body.String(), "an operator can grant this action") {
					t.Errorf("operator grant hint missing: %s", w.Body)
				}
				rec := receipts.requireReceipt(t, "taint_policy").ActionRecord
				if rec.Verdict != config.ActionBlock || rec.TaintDecisionReason != tc.reason {
					t.Errorf("receipt verdict=%q reason=%q, want block with %q", rec.Verdict, rec.TaintDecisionReason, tc.reason)
				}
			}
		})
	}
}

func TestForwardTaskPermissionRefusesRotationDuringRequestBinding(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(upstream.Close)
	_, p, stop := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
		cfg.SessionProfiling.Enabled = true
		cfg.RequestBodyScanning.Enabled = false
	})
	t.Cleanup(stop)
	installForwardTestDialer(p, upstream.Listener.Addr().String())
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://peer.vendor.example/update", nil)
	_, id := p.resolveAgentFromRequest(req)
	clientIP, _ := requestMeta(req)
	cfg := p.cfgPtr.Load()
	rec := p.sessionMgrPtr.Load().GetOrCreate(responseTaintSessionKey(cfg, firstNonEmptyString(id.Name, agentAnonymous), clientIP, id.Auth))
	observeHTTPResponseFindings(rec, cfg, "http://status.vendor.example/source", "text/plain", "forward_response", []session.HostileFindingKind{session.FindingInspectionIncomplete})
	req.Body = io.NopCloser(taskRequestReader(func([]byte) (int, error) {
		rec.BeginNewTask("rotated while reading")
		return 0, io.EOF
	}))
	w := httptest.NewRecorder()
	p.handleForwardHTTP(w, req)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), session.TaskApprovalStale) || calls.Load() != 0 {
		t.Fatalf("status=%d upstream calls=%d body=%q, want stale task refusal with no upstream call", w.Code, calls.Load(), w.Body)
	}
}

func TestForwardTaskPermissionAtReceiptConfirmation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		rotate bool
		status int
		calls  int32
		reason string
	}{
		{name: "task_changed", rotate: true, status: http.StatusForbidden, reason: session.TaskApprovalStale},
		{name: "grant_current", status: http.StatusNoContent, calls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const actor = "bound-worker"
			const target = "http://peer.vendor.example/update"
			var calls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(upstream.Close)
			_, p, stop := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
				cfg.SessionProfiling.Enabled = true
				cfg.FlightRecorder.RequireReceipts = true
				cfg.Agents = map[string]config.AgentProfile{actor: {}}
			})
			t.Cleanup(stop)
			p.approver = nil
			installForwardTestDialer(p, upstream.Listener.Addr().String())
			receipts := newReceiptProxyHelperWithMetrics(t, p.metrics)
			t.Cleanup(func() { _ = receipts.rec.Close() })
			if err := receipts.emitter.EmitSessionOpen(); err != nil {
				t.Fatal(err)
			}
			p.receiptEmitterPtr.Store(receipts.emitter)

			req := httptest.NewRequestWithContext(edition.WithAgentOverride(t.Context(), actor), http.MethodPost, target, nil)
			_, id := p.resolveAgentFromRequest(req)
			if id.Auth != envelope.ActorAuthBound {
				t.Fatalf("actor auth = %s, want bound", id.Auth)
			}
			clientIP, _ := requestMeta(req)
			cfg := p.cfgPtr.Load()
			rec := p.sessionMgrPtr.Load().GetOrCreate(responseTaintSessionKey(cfg, id.Name, clientIP, id.Auth))
			observeHTTPResponseFindings(rec, cfg, "http://status.vendor.example/source", "text/plain", "forward_response", []session.HostileFindingKind{session.FindingInspectionIncomplete})
			rec.BindTaskSubject("forward:" + actor)
			responseencoding.RequestIdentity(req.Header)
			if err := rec.installTaskPermission(rec.TaskSnapshot().CurrentTaskID, session.TaskPermission{
				Action: forwardRequestTaskAction(req, nil), ExpiresAt: time.Now().Add(time.Hour),
			}); err != nil {
				t.Fatal(err)
			}

			syncStarted := make(chan struct{})
			releaseSync := make(chan struct{})
			release := sync.OnceFunc(func() { close(releaseSync) })
			defer release()
			var firstSync sync.Once
			receipts.rec.SetSyncForTest(func(f *os.File) error {
				firstSync.Do(func() {
					close(syncStarted)
					<-releaseSync
				})
				return f.Sync()
			})
			w := httptest.NewRecorder()
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				p.handleForwardHTTP(w, req)
			}()
			select {
			case <-syncStarted:
			case <-finished:
				t.Fatalf("request returned before confirmation: status=%d body=%q", w.Code, w.Body)
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("required receipt did not reach confirmation")
			}
			var rotatedTaskID string
			if tc.rotate {
				rec.BeginNewTask("next task")
				rotatedTaskID = rec.TaskSnapshot().CurrentTaskID
			}
			release()
			select {
			case <-finished:
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("request did not finish after confirmation")
			}

			if w.Code != tc.status || calls.Load() != tc.calls || !strings.Contains(w.Body.String(), tc.reason) {
				t.Fatalf("status=%d upstream calls=%d body=%q, want status=%d calls=%d reason=%q",
					w.Code, calls.Load(), w.Body, tc.status, tc.calls, tc.reason)
			}
			chain := receipts.findReceipts(t)
			if len(chain) != 3 {
				t.Fatalf("receipt count=%d, want session_open plus one intent and one outcome", len(chain))
			}
			if verified := receipt.VerifyChain(chain, receipts.pubHex); !verified.Valid {
				t.Fatalf("verify receipts: %s", verified.Error)
			}
			intent, outcome := chain[1].ActionRecord, chain[2].ActionRecord
			if intent.DecisionPhase != receipt.DecisionPhaseIntent || intent.Verdict != config.ActionAllow ||
				intent.TaintDecisionReason != session.TaskPermissionGranted ||
				outcome.DecisionPhase != receipt.DecisionPhaseOutcome || outcome.ActionID != intent.ActionID ||
				w.Header().Get(blockreason.HeaderRecordedReceipt) != intent.ActionID {
				t.Fatalf("expected a granted intent and linked outcome, got intent=%+v outcome=%+v", intent, outcome)
			}
			if tc.rotate {
				if outcome.Verdict != config.ActionBlock || outcome.TaintDecision != session.PolicyBlock.String() ||
					outcome.TaintDecisionReason != session.TaskApprovalStale ||
					outcome.Pattern != receiptOutcomePattern("403", 0, session.TaskApprovalStale) {
					t.Fatalf("expected a blocked stale-task outcome, got %+v", outcome)
				}
				// The refusal records the task that made the admission stale.
				if outcome.SessionTaskID != rotatedTaskID || outcome.SessionTaskID == intent.SessionTaskID {
					t.Fatalf("stale outcome task=%q intent task=%q, want rotated task %q", outcome.SessionTaskID, intent.SessionTaskID, rotatedTaskID)
				}
			} else if outcome.Verdict != config.ActionAllow || outcome.Pattern != receiptOutcomePattern("204", 0, "complete") {
				t.Fatalf("expected a successful outcome, got %+v", outcome)
			}
		})
	}
}

func TestForwardTaskReleaseRequiresCurrentGrant(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	sm := NewSessionManager(&cfg.SessionProfiling, nil, nil)
	t.Cleanup(sm.Close)
	const actor = "worker"
	rec := sm.GetOrCreate(actor)
	rec.BindTaskSubject(actor)
	task := forwardTaskAction{subject: actor, action: session.TaskAction{
		Method: http.MethodPost, Destination: "http://peer.vendor.example/update", Digest: strings.Repeat("a", 64),
	}}
	generation := rec.TaskSnapshot()
	if err := rec.installTaskPermission(generation.CurrentTaskID, session.TaskPermission{
		Action: task.action, ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, reason string
		rec          session.Recorder
		want         bool
	}{
		{"active_grant", session.TaskPermissionGranted, rec, true},
		{"grant_without_recorder", session.TaskPermissionGranted, nil, false},
		{"approval_without_recorder", session.TaskApprovalGranted, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decision := taintDecision{Task: generation, Result: session.PolicyDecisionResult{Reason: tc.reason}}
			if got := forwardTaskAdmissionCurrent(tc.rec, task, decision); got != tc.want {
				t.Errorf("release permitted=%t, want %t", got, tc.want)
			}
		})
	}
	rec.mu.Lock()
	rec.taskPermissions[0].ExpiresAt = time.Now().Add(-time.Hour)
	rec.mu.Unlock()
	decision := taintDecision{Task: generation, Result: session.PolicyDecisionResult{Reason: session.TaskPermissionGranted}}
	if forwardTaskAdmissionCurrent(rec, task, decision) {
		t.Fatal("expired task grant remained eligible for release")
	}
}

// A forward request whose required receipt is still waiting for a scan slot
// never reaches the upstream once its context ends. A client that left gets
// the ordinary cancellation answer; a cancellation Pipelock made itself, such
// as a revoked license, stays a block. Neither case marks the emitter
// unhealthy.
func TestForwardRequiredReceiptQueuedScanCancellation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		cause  error
		status int
		body   string
	}{
		{name: "client_gone", cause: context.Canceled, status: http.StatusServiceUnavailable, body: clientCanceledStatusText},
		{name: "license_revoked", cause: errAgentLicenseRevoked, status: http.StatusForbidden, body: "receipt emission failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(upstream.Close)
			_, p, stop := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
				cfg.FlightRecorder.RequireReceipts = true
			})
			t.Cleanup(stop)
			installForwardTestDialer(p, upstream.Listener.Addr().String())

			sc := scanner.MustNew(config.Defaults())
			t.Cleanup(sc.Close)
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: t.TempDir(), Redact: true}, sc, priv)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rec.Close() })
			emitter := receipt.NewEmitter(receipt.EmitterConfig{
				Recorder: rec, PrivKey: priv, ConfigHash: coverageTestConfigHash,
				Principal: coverageTestPrincipal, Actor: coverageTestActor, Metrics: p.metrics,
			})
			if err := emitter.EmitSessionOpen(); err != nil {
				t.Fatal(err)
			}
			p.receiptEmitterPtr.Store(emitter)

			holdReceiptScanSlots(t, rec)
			queued := waitForQueuedReceiptScan(t, rec)
			reqCtx, cancelReq := context.WithCancelCause(t.Context())
			defer cancelReq(nil)
			req := httptest.NewRequestWithContext(reqCtx, http.MethodPost, "http://peer.vendor.example/update", nil)
			w := httptest.NewRecorder()
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				p.handleForwardHTTP(w, req)
			}()
			select {
			case <-queued:
			case <-finished:
				t.Fatalf("request finished before its receipt scan queued: status=%d body=%q", w.Code, w.Body)
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("receipt scan never queued for a slot")
			}
			cancelReq(tc.cause)
			select {
			case <-finished:
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("canceled request stayed queued for a receipt scan slot")
			}
			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.body) || calls.Load() != 0 {
				t.Fatalf("status=%d body=%q upstream calls=%d, want status=%d body containing %q and no upstream call",
					w.Code, w.Body, calls.Load(), tc.status, tc.body)
			}
			if err := emitter.HealthError(); err != nil {
				t.Fatalf("cancellation changed emitter health: %v", err)
			}
			assertMetricsNotContain(t, p.metrics, `pipelock_required_receipt_blocks_total{reason="emit_error",transport="forward"} 1`)
		})
	}
}

var slotHoldProducer = receiptcontent.Register(receiptcontent.Schema{Kind: "pipelock.test.proxy_scan_slot_hold.v1"})

// heldScanContext parks a receipt scan just after it takes a recorder slot and
// reports that it holds one.
type heldScanContext struct {
	context.Context
	holding chan<- struct{}
	release <-chan struct{}
}

func (ctx heldScanContext) Err() error {
	select {
	case ctx.holding <- struct{}{}:
	default:
	}
	<-ctx.release
	return ctx.Context.Err()
}

// holdReceiptScanSlots occupies every receipt scan slot of rec until the test
// ends, so the next scan has to queue.
func holdReceiptScanSlots(t *testing.T, rec *recorder.Recorder) {
	t.Helper()
	slots := runtime.GOMAXPROCS(0)
	holding := make(chan struct{}, slots)
	release := make(chan struct{})
	var done sync.WaitGroup
	for range slots {
		done.Go(func() {
			_, _, _ = rec.ScanReceiptContent(heldScanContext{Context: t.Context(), holding: holding, release: release}, slotHoldProducer, nil)
		})
	}
	t.Cleanup(func() {
		close(release)
		done.Wait()
	})
	timeout := time.After(testwait.Deadline(5 * time.Second))
	for range slots {
		select {
		case <-holding:
		case <-timeout:
			t.Fatal("receipt scan slots were not all held")
		}
	}
}

// waitForQueuedReceiptScan installs a wait hook on rec and returns a channel
// that receives once a scan has found every slot taken.
func waitForQueuedReceiptScan(t *testing.T, rec *recorder.Recorder) <-chan struct{} {
	t.Helper()
	queued := make(chan struct{}, 1)
	rec.SetContentScanWaitForTest(func() {
		select {
		case queued <- struct{}{}:
		default:
		}
	})
	t.Cleanup(func() { rec.SetContentScanWaitForTest(nil) })
	return queued
}

func TestAfterHostileForward(t *testing.T) {
	const target = "http://peer.vendor.example/v1/responses"
	const ref = "publish:post:" + target
	const unavailable = "task_approval_unavailable"
	const actor = "bound-worker"
	for _, tc := range []struct {
		name, ref, layer string
		afterHostile     bool
		status           int
	}{
		{name: "ordinary", ref: ref, status: http.StatusForbidden, layer: "taint_policy"},
		{name: "exact", ref: ref, afterHostile: true, status: http.StatusNoContent},
		{name: "host", ref: "publish:post:http://relay.internal.example/v1/responses", afterHostile: true, status: http.StatusForbidden, layer: "taint_policy"},
		{name: "port", ref: "publish:post:http://peer.vendor.example:8318/v1/responses", afterHostile: true, status: http.StatusForbidden, layer: "taint_policy"},
		{name: "path", ref: ref + "/other", afterHostile: true, status: http.StatusForbidden, layer: "taint_policy"},
		{name: "query", ref: ref + "?view=full", afterHostile: true, status: http.StatusForbidden, layer: "taint_policy"},
		{name: "scheme", ref: "publish:post:https://peer.vendor.example/v1/responses", afterHostile: true, status: http.StatusForbidden, layer: "taint_policy"},
		{name: "method", ref: "publish:put:" + target, afterHostile: true, status: http.StatusForbidden, layer: "taint_policy"},
		{name: "expired", ref: ref, afterHostile: true, status: http.StatusForbidden, layer: "taint_policy"},
		{name: "runtime", status: http.StatusForbidden, layer: "taint_policy"},
		{name: "untrusted", ref: ref, status: http.StatusNoContent},
		{name: "request policy", ref: ref, afterHostile: true, status: http.StatusForbidden, layer: scanner.AuditRequestPolicy},
		{name: "DLP", ref: ref, afterHostile: true, status: http.StatusForbidden, layer: scanner.ScannerBodyDLP},
		{name: "kill switch", ref: ref, afterHostile: true, status: http.StatusForbidden, layer: scanner.AuditKillSwitch},
		{name: "airlock", ref: ref, afterHostile: true, status: http.StatusForbidden, layer: scanner.AuditAirlock},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(upstream.Close)
			var logs attackLogBuffer
			logger, err := audit.NewWithStream("json", "stdout", "", true, true, &logs)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(logger.Close)
			_, p, stop := setupForwardProxyWithLogger(t, logger, func(cfg *config.Config) {
				cfg.SessionProfiling.Enabled = true
				cfg.Agents = map[string]config.AgentProfile{actor: {}}
				if tc.name == "runtime" {
					cfg.KillSwitch.APIToken = "test-operator"
				}
				if tc.ref != "" {
					override := config.TaintTrustOverride{Scope: "action", ActionMatch: tc.ref, AfterHostile: tc.afterHostile, ExpiresAt: time.Now().Add(time.Hour)}
					if tc.name == "expired" {
						override.ExpiresAt = time.Now().Add(-time.Hour)
					}
					cfg.Taint.TrustOverrides = []config.TaintTrustOverride{override}
				}
				switch tc.layer {
				case scanner.AuditRequestPolicy:
					configureAfterHostileRequestBlock(cfg, "peer.vendor.example")
				case scanner.ScannerBodyDLP:
					cfg.RequestBodyScanning.Enabled = true
					cfg.RequestBodyScanning.Action = config.ActionBlock
				case scanner.AuditAirlock:
					cfg.AdaptiveEnforcement.Enabled = true
					cfg.Airlock.Enabled = true
				}
			})
			t.Cleanup(stop)
			p.approver = nil
			installForwardTestDialer(p, upstream.Listener.Addr().String())
			receipts := newReceiptProxyHelperWithMetrics(t, p.metrics)
			p.receiptEmitterPtr.Store(receipts.emitter)

			body := "hello"
			if tc.layer == scanner.ScannerBodyDLP {
				body = "credential=" + "AKIA" + "IOSFODNN7EXAMPLE"
			}
			req := httptest.NewRequestWithContext(edition.WithAgentOverride(t.Context(), actor), http.MethodPost, target, strings.NewReader(body))
			req.Header.Set("Content-Type", "text/plain")
			clientIP, _ := requestMeta(req)
			cfg := p.CurrentConfig()
			_, id := p.resolveAgentFromRequest(req)
			key := responseTaintSessionKey(cfg, id.Name, clientIP, id.Auth)
			rec := p.sessionMgrPtr.Load().GetOrCreate(key)
			if tc.name == "untrusted" {
				observeHTTPResponseTaint(rec, cfg, "https://docs.vendor.example/page", "text/plain", "forward_response", false)
			} else {
				observeHTTPResponseFindings(rec, cfg, "https://docs.vendor.example/page", "text/plain", "forward_response", []session.HostileFindingKind{session.FindingInspectionIncomplete})
			}
			switch tc.name {
			case "runtime":
				payload, err := json.Marshal(trustOverrideRequest{Scope: "task", ActionMatch: ref, ExpiresAt: time.Now().Add(time.Hour)})
				if err != nil {
					t.Fatal(err)
				}
				trust := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/sessions/"+url.PathEscape(key)+"/trust", bytes.NewReader(payload))
				trust.Header.Set("Authorization", "Bearer "+cfg.KillSwitch.APIToken)
				reply := httptest.NewRecorder()
				p.SessionAPI().HandleTrust(reply, trust)
				if reply.Code != http.StatusOK {
					t.Fatalf("trust install returned %d: %s", reply.Code, reply.Body)
				}
				if !runtimeTrustOverrideApplies(rec.RuntimeTrustOverrides(), rec.TaskSnapshot(), rec.RiskSnapshot(), ref) {
					t.Fatal("runtime override fixture does not match")
				}
			case "kill switch":
				p.ks = killswitch.New(cfg)
				p.ks.SetAPI(true)
				p.client.Transport = killSwitchEgressTransport{next: p.client.Transport, ks: p.ks, onDeny: p.recordEgressKillSwitchDeny}
			case "airlock":
				rec.ForceSetAirlockTierAllScopes(config.AirlockTierHard, airlockTriggerManual, airlockSourceAdminAPI)
			}
			if tc.afterHostile && tc.ref == ref && tc.name != "expired" {
				d := evaluateHTTPTaskTaint(cfg, rec, req.Method, req.URL, true, &forwardTaskAction{})
				if d.Result.Reason != session.TaintTrustOverrideAfterHostile {
					t.Fatalf("expected override to clear taint step, got %+v", d.Result)
				}
			}
			w := httptest.NewRecorder()
			p.handleForwardHTTP(w, req)
			wantCalls := int32(0)
			if tc.status == http.StatusNoContent {
				wantCalls = 1
			}
			if w.Code != tc.status || calls.Load() != wantCalls {
				t.Fatalf("status=%d calls=%d body=%s, want %d and %d", w.Code, calls.Load(), w.Body, tc.status, wantCalls)
			}
			if tc.layer == "taint_policy" && !strings.Contains(w.Body.String(), unavailable) {
				t.Fatalf("response lacks %s: %s", unavailable, w.Body)
			}
			if tc.layer != "" && !strings.Contains(logs.String(), tc.layer) {
				t.Fatalf("missing %s audit evidence: %s", tc.layer, logs.String())
			}
			switch tc.name {
			case "ordinary":
				for _, want := range []string{unavailable, "POST /api/v1/sessions/{key}/task", "after_hostile: true"} {
					if !strings.Contains(logs.String(), want) {
						t.Fatalf("refusal audit lacks %q: %s", want, logs.String())
					}
				}
			case "exact", "untrusted":
				wantReason := session.TaintTrustOverrideAfterHostile
				if tc.name == "untrusted" {
					wantReason = "taint_trust_override"
				} else if !strings.Contains(logs.String(), wantReason) {
					t.Fatalf("allow audit lacks %s: %s", wantReason, logs.String())
				}
				if !slices.ContainsFunc(receipts.findReceipts(t), func(r receipt.Receipt) bool {
					return r.ActionRecord.TaintDecisionReason == wantReason && r.ActionRecord.TaintDecision == config.ActionAllow
				}) {
					t.Fatalf("missing allowed receipt with %q", wantReason)
				}
			}
		})
	}
}

func configureAfterHostileRequestBlock(cfg *config.Config, host string) {
	cfg.RequestPolicy.Enabled = true
	cfg.RequestPolicy.Rules = []config.RequestPolicyRule{{
		Name: "deny-responses", Action: config.ActionBlock, Reason: "request policy fixture",
		Route: config.RequestPolicyRoute{Hosts: []string{host}, Methods: []string{http.MethodPost}, PathPrefixes: []string{"/v1/responses"}},
	}}
}

func TestAfterHostileForwardRedirects(t *testing.T) {
	const root = "http://peer.vendor.example"
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var starts, hops atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path == "/start" {
					starts.Add(1)
					w.Header().Set("Location", root+"/hop")
					w.WriteHeader(status)
					return
				}
				hops.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(upstream.Close)
			_, p, stop := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
				cfg.SessionProfiling.Enabled = true
				for _, path := range []string{"/start", "/hop"} {
					cfg.Taint.TrustOverrides = append(cfg.Taint.TrustOverrides, config.TaintTrustOverride{
						Scope: "action", AfterHostile: true, ActionMatch: "publish:post:" + root + path, ExpiresAt: time.Now().Add(time.Hour),
					})
				}
			})
			t.Cleanup(stop)
			p.approver = nil
			installForwardTestDialer(p, upstream.Listener.Addr().String())
			cfg := p.CurrentConfig()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, root+"/start", nil)
			clientIP, _ := requestMeta(req)
			_, id := p.resolveAgentFromRequest(req)
			rec := p.sessionMgrPtr.Load().GetOrCreate(responseTaintSessionKey(cfg, id.Name, clientIP, id.Auth))
			observeHTTPResponseFindings(rec, cfg, "https://docs.vendor.example/page", "text/plain", "forward_response", []session.HostileFindingKind{session.FindingInspectionIncomplete})
			w := httptest.NewRecorder()
			p.handleForwardHTTP(w, req)
			if w.Code != http.StatusForbidden || starts.Load() != 1 || hops.Load() != 0 || !strings.Contains(w.Body.String(), session.TaskPermissionRequired) {
				t.Fatalf("status=%d starts=%d hops=%d, body=%s", w.Code, starts.Load(), hops.Load(), w.Body)
			}
		})
	}
}

// after_hostile entries match literally even below hostile taint. Ordinary
// override matching treats "?" as a glob, so it must skip these entries.
func TestAfterHostileOverrideMatchesLiterallyBelowHostile(t *testing.T) {
	cfg := config.Defaults()
	cfg.Taint.Enabled = true
	// Strict keeps the untrusted-exposure publish hold this test exercises.
	cfg.Taint.Policy = config.ModeStrict
	rec := &SessionState{}
	observeHTTPResponseTaint(rec, cfg, "https://docs.vendor.example/page", "text/plain", "forward_response", false)
	exact, err := url.Parse("http://peer.vendor.example/v1/a?b=1")
	if err != nil {
		t.Fatal(err)
	}
	other, err := url.Parse("http://peer.vendor.example/v1/aXb=1")
	if err != nil {
		t.Fatal(err)
	}
	baseline := evaluateHTTPTaint(cfg, rec, http.MethodPost, other, true)
	if baseline.Result.Decision == session.PolicyAllow || baseline.Risk.Level >= session.TaintExternalHostile {
		t.Fatalf("fixture: risk=%v result=%+v", baseline.Risk.Level, baseline.Result)
	}
	cfg.Taint.TrustOverrides = []config.TaintTrustOverride{{
		Scope: "action", AfterHostile: true, ActionMatch: evaluateHTTPTaint(cfg, rec, http.MethodPost, exact, true).ActionRef, ExpiresAt: time.Now().Add(time.Hour),
	}}
	if got := evaluateHTTPTaint(cfg, rec, http.MethodPost, exact, true); got.Result.Reason != "taint_trust_override" {
		t.Fatalf("exact action = %+v, want taint_trust_override", got.Result)
	}
	if got := evaluateHTTPTaint(cfg, rec, http.MethodPost, other, true); got.Result.Decision == session.PolicyAllow {
		t.Fatalf("glob-like action = %+v, want no override", got.Result)
	}
}

func TestAfterHostileOverrideDefaultPortUserinfoAndBelowHostileReload(t *testing.T) {
	_, p, stop := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
		cfg.Taint.Enabled = true
		// Strict keeps the untrusted-exposure publish hold this test exercises.
		cfg.Taint.Policy = config.ModeStrict
		cfg.Taint.TrustOverrides = []config.TaintTrustOverride{{
			Scope:        "action",
			AfterHostile: true,
			ActionMatch:  "publish:post:https://api.vendor.example/v1/responses",
			ExpiresAt:    time.Now().Add(time.Hour),
		}}
	})
	t.Cleanup(stop)
	cfg := p.CurrentConfig()

	hostileRec := &SessionState{}
	observeHTTPResponseFindings(hostileRec, cfg, "https://docs.vendor.example/page", "text/plain", "forward_response", []session.HostileFindingKind{session.FindingInspectionIncomplete})
	task := &forwardTaskAction{subject: "test", action: session.TaskAction{Method: http.MethodPost, Destination: "https://api.vendor.example:443/v1/responses", Digest: "abc"}}

	defaultPortURL, err := url.Parse("https://api.vendor.example:443/v1/responses")
	if err != nil {
		t.Fatal(err)
	}
	if got := evaluateHTTPTaskTaint(cfg, hostileRec, http.MethodPost, defaultPortURL, true, task); got.Result.Reason != session.TaintTrustOverrideAfterHostile {
		t.Fatalf("default-port intercepted HTTPS = %+v, want %s", got.Result, session.TaintTrustOverrideAfterHostile)
	}

	otherPortURL, err := url.Parse("https://api.vendor.example:8443/v1/responses")
	if err != nil {
		t.Fatal(err)
	}
	if got := evaluateHTTPTaskTaint(cfg, hostileRec, http.MethodPost, otherPortURL, true, task); got.Result.Decision == session.PolicyAllow {
		t.Fatalf("non-default port = %+v, want refusal", got.Result)
	}

	userinfoURL, err := url.Parse("https://user:pass@api.vendor.example/v1/responses")
	if err != nil {
		t.Fatal(err)
	}
	if got := evaluateHTTPTaskTaint(cfg, hostileRec, http.MethodPost, userinfoURL, true, task); got.Result.Decision == session.PolicyAllow {
		t.Fatalf("userinfo URL under hostile taint = %+v, want refusal", got.Result)
	}

	untrustedRec := &SessionState{}
	observeHTTPResponseTaint(untrustedRec, cfg, "https://docs.vendor.example/page", "text/plain", "forward_response", false)
	if got := evaluateHTTPTaskTaint(cfg, untrustedRec, http.MethodPost, userinfoURL, true, task); got.Result.Decision == session.PolicyAllow {
		t.Fatalf("userinfo URL below hostile taint = %+v, want refusal", got.Result)
	}

	belowHostile := evaluateHTTPTaskTaint(cfg, untrustedRec, http.MethodPost, defaultPortURL, true, task)
	if belowHostile.Result.Reason != "taint_trust_override" || !belowHostile.AfterHostileOverride {
		t.Fatalf("below-hostile admission = %+v, want taint_trust_override with AfterHostileOverride", belowHostile)
	}
	if !p.afterHostileOverrideCurrent(belowHostile) {
		t.Fatal("expected live config to confirm unchanged below-hostile after_hostile override")
	}
	updated := cfg.Clone()
	updated.Taint.TrustOverrides = nil
	p.cfgPtr.Store(updated)
	if p.afterHostileOverrideCurrent(belowHostile) {
		t.Fatal("expected revoked below-hostile after_hostile override to fail live config check")
	}

	// Explicit default-port action_match still matches default-port HTTPS, and
	// reloading from the canonical form to the explicit :443 form keeps the
	// admitted request valid while removing both still fails closed.
	explicitPortCfg := cfg.Clone()
	explicitPortCfg.Taint.TrustOverrides[0].ActionMatch = "publish:post:https://api.vendor.example:443/v1/responses"
	explicitAdmitted := evaluateHTTPTaskTaint(explicitPortCfg, hostileRec, http.MethodPost, defaultPortURL, true, task)
	if explicitAdmitted.Result.Reason != session.TaintTrustOverrideAfterHostile {
		t.Fatalf("explicit :443 action_match = %+v, want %s", explicitAdmitted.Result, session.TaintTrustOverrideAfterHostile)
	}
	p.cfgPtr.Store(cfg)
	if !p.afterHostileOverrideCurrent(explicitAdmitted) {
		t.Fatal("expected live canonical override to satisfy explicit :443 admission after reload")
	}
	p.cfgPtr.Store(explicitPortCfg)
	if !p.afterHostileOverrideCurrent(belowHostile) {
		t.Fatal("expected live explicit :443 override to satisfy canonical admission after reload")
	}
	p.cfgPtr.Store(updated)
	if p.afterHostileOverrideCurrent(belowHostile) || p.afterHostileOverrideCurrent(explicitAdmitted) {
		t.Fatal("expected removing both canonical and explicit :443 overrides to fail live check")
	}

	// Clean-session request already allowed by matrix must not flag AfterHostileOverride.
	cleanRec := &SessionState{}
	cleanDecision := evaluateHTTPTaskTaint(cfg, cleanRec, http.MethodPost, defaultPortURL, true, task)
	if cleanDecision.Result.Decision != session.PolicyAllow || cleanDecision.AfterHostileOverride {
		t.Fatalf("clean-session decision = %+v, want allow without AfterHostileOverride", cleanDecision)
	}
	if !p.afterHostileOverrideCurrent(cleanDecision) {
		t.Fatal("expected clean-session decision to stay valid after override removal")
	}
}
