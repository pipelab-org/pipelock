// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/proxy"
)

func TestReloadStatusListenerReport(t *testing.T) {
	const current = `{"observed_at":"2026-12-01T00:00:00Z","mode":"balanced","enforce":true,"forward_proxy_enabled":false,"websocket_proxy_enabled":false,"tls_interception_enabled":false,"kill_switch_active":false,
	"listeners":[{"listen":"127.0.0.1:8000","bound_address":"127.0.0.1:8000","state":"accepting"},{"profile":"reader","listen":"127.0.0.1:8001","state":"omitted","reason":"license_unavailable"}],
	"unavailable_profiles":[{"profile":"source","reason":"build_unsupported"}],"future_field":true}`
	const window = `"activity":{"since":"2026-11-30T23:00:00Z","through":"2026-12-01T00:00:00Z","requests":{"allowed":0,"blocked":1,"unknown":0,"pending":0},"tunnels":{"allowed":0,"blocked":0,"unknown":0,"pending":0},"websockets":{"allowed":0,"blocked":0,"unknown":0,"pending":0},"last_decision":{"at":"2026-11-30T23:59:00Z","transport":"fetch","verdict":"block"}}`
	active := strings.Replace(current, `"state":"accepting"`, `"state":"accepting",`+window, 1)
	named := strings.Replace(current, `"state":"omitted","reason":"license_unavailable"`, `"state":"accepting","bound_address":"[::1]:8001","mode":"strict","enforce":false`, 1)
	fallback := strings.Replace(current, `"listeners":`, `"default_profile":{"mode":"audit","enforce":false},"listeners":`, 1)
	// Both ports of one profile and the fallback come from the same loaded policy.
	const dedicated = `{"profile":"_default","listen":"127.0.0.1:8002","bound_address":"127.0.0.1:8002","state":"accepting","mode":"audit","enforce":false},{"profile":"reader",`
	fallbackPort := strings.Replace(fallback, `{"profile":"reader",`, dedicated, 1)
	older := strings.Replace(current, `{"profile":"reader",`, dedicated, 1)
	unavailable := strings.NewReplacer(`"source"`, `"reader"`, `"build_unsupported"`, `"license_unavailable"`).Replace(current)
	closed := strings.Replace(unavailable, `"state":"omitted"`, `"state":"closed","bound_address":"127.0.0.1:8001"`, 1)
	twoPorts := strings.Replace(named, `{"profile":"reader",`, `{"profile":"reader","listen":"127.0.0.1:8003","bound_address":"127.0.0.1:8003","state":"accepting","mode":"strict","enforce":false},{"profile":"reader",`, 1)
	noDecision := strings.Replace(active, `,"last_decision":{"at":"2026-11-30T23:59:00Z","transport":"fetch","verdict":"block"}`, "", 1)
	idle := strings.Replace(noDecision, `"blocked":1,"unknown":0,"pending":0`, `"blocked":0,"unknown":1,"pending":2`, 1)
	tunnel := strings.NewReplacer(`"tunnels":{"allowed":0`, `"tunnels":{"allowed":1`, `"fetch"`, `"connect"`, `"block"`, `"allow"`).Replace(active)
	ws := strings.NewReplacer(`"websockets":{"allowed":0,"blocked":0`, `"websockets":{"allowed":0,"blocked":1`, `"fetch"`, `"websocket"`).Replace(active)
	for _, tc := range []struct {
		name, payload string
		want          []string
		fail          bool
	}{
		{"current", current, []string{"mode=balanced", "enforce=true", "forwarding=false", "127.0.0.1:8000", "accepting", "reader", "omitted", "license_unavailable", "source", "build_unsupported"}, false},
		{"effective profile", named, []string{"profile reader", "bound_address=[::1]:8001", "mode=strict  enforce=false"}, false},
		{"shared fallback", fallback, []string{"base mode=balanced  enforce=true", "fallback _default  mode=audit  enforce=false", "shared  127.0.0.1:8000  accepting"}, false},
		{"missing fallback enforce", strings.Replace(fallback, `,"enforce":false`, "", 1), nil, true},
		{"null fallback enforce", strings.Replace(fallback, `"enforce":false`, `"enforce":null`, 1), nil, true},
		{"unknown fallback mode", strings.Replace(fallback, `"audit"`, `"unknown"`, 1), nil, true},
		{"unavailable fallback", strings.Replace(fallback, `"source"`, `"_default"`, 1), nil, true},
		{"fallback with its own port", fallbackPort, []string{"fallback _default  mode=audit  enforce=false", "profile _default  127.0.0.1:8002  accepting  mode=audit  enforce=false"}, false},
		{"older daemon with a fallback port", older, []string{"profile _default  127.0.0.1:8002  accepting  mode=audit  enforce=false"}, false},
		{"unavailable fallback with effective port policy", strings.Replace(older, `"source"`, `"_default"`, 1), nil, true},
		{"unavailable named profile with effective port policy", strings.Replace(named, `"source"`, `"reader"`, 1), nil, true},
		{"unavailable profile with closed port", closed, []string{"127.0.0.1:8001  closed", "profile reader unavailable"}, false},
		{"unavailable profile with omitted port", unavailable, []string{"127.0.0.1:8001  omitted", "profile reader unavailable"}, false},
		{"fallback mode conflicts with its port", strings.Replace(fallbackPort, `"mode":"audit"`, `"mode":"strict"`, 1), nil, true},
		{"fallback enforce conflicts with its port", strings.Replace(fallbackPort, `"enforce":false`, `"enforce":true`, 1), nil, true},
		{"one profile on two ports", twoPorts, []string{"127.0.0.1:8003  accepting  mode=strict  enforce=false"}, false},
		{"one profile with two policies", strings.Replace(twoPorts, `"mode":"strict"`, `"mode":"audit"`, 1), nil, true},
		{"shared socket has no single policy", strings.Replace(current, `"state":"accepting"`, `"state":"accepting","mode":"strict","enforce":true`, 1), nil, true},
		{"decision", active, []string{"HTTP requests", "blocked=1", "last decision", "fetch", "block"}, false},
		{"open tunnel", tunnel, []string{"CONNECT  allowed=1", "connect  allow"}, false},
		{"websocket", ws, []string{"WebSocket opens  allowed=0  blocked=1", "websocket  block"}, false},
		{"no decision yet", idle, []string{"allowed=0  blocked=0  pending=2  unknown=1"}, false},
		{"missing decision", noDecision, nil, true},
		{"unknown transport", strings.Replace(active, `"fetch"`, `"unknown"`, 1), nil, true},
		{"transport has no decisions", strings.Replace(active, `"fetch"`, `"connect"`, 1), nil, true},
		{"incomplete counts", strings.Replace(active, `"blocked":1,`, "", 1), nil, true},
		{"contradictory counts", strings.Replace(active, `"blocked":1`, `"blocked":0`, 1), nil, true},
		{"before start", strings.Replace(active, "23:59:00", "22:59:00", 1), []string{"config accepted", "activity unavailable"}, false},
		{"after sample", strings.Replace(active, "11-30T23:59:00", "12-01T00:00:01", 1), []string{"config accepted", "activity unavailable"}, false},
		{"window past observation", strings.Replace(active, `"through":"2026-12-01T00:00:00Z"`, `"through":"2026-12-01T00:00:01Z"`, 1), []string{"config accepted", "activity unavailable"}, false},
		{"zero time", strings.Replace(active, "2026-11-30T23:59:00Z", "0001-01-01T00:00:00Z", 1), nil, true},
		{"blank address", strings.Replace(current, `"listen":"127.0.0.1:8000"`, `"listen":""`, 1), nil, true},
		{"omitted but bound", strings.Replace(current, `"state":"omitted"`, `"state":"omitted","bound_address":"127.0.0.1:8001"`, 1), nil, true},
		{"mode without enforce", strings.Replace(named, `,"enforce":false`, "", 1), nil, true},
		{"unavailable without cause", strings.Replace(current, "build_unsupported", "", 1), nil, true},
		{"unknown state", strings.Replace(current, "accepting", "future_state", 1), nil, true},
		{"unknown mode", strings.Replace(current, "balanced", "unknown", 1), nil, true},
		{"profile mode", strings.Replace(current, `"state":"accepting"`, `"state":"accepting","profile":"writer","mode":"strict","enforce":false`, 1), nil, true},
		{"older daemon", "", []string{"runtime observations unavailable"}, false},
		{"missing flag", strings.Replace(current, `"enforce":true,`, "", 1), nil, true},
		{"null flag", strings.Replace(current, `"enforce":true`, `"enforce":null`, 1), nil, true},
		{"missing address", strings.Replace(current, `"bound_address":"127.0.0.1:8000",`, "", 1), nil, true},
		{"missing time", strings.Replace(current, `"observed_at":"2026-12-01T00:00:00Z",`, "", 1), nil, true},
		{"conflict", strings.Replace(current, `"enforce":true`, `"enforce":true,"Enforce":false`, 1), nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, err := json.Marshal(validReloadTestOutcome())
			if err != nil {
				t.Fatal(err)
			}
			body := string(base)
			if tc.payload != "" {
				body = strings.TrimSuffix(body, "}") + `,"runtime":` + tc.payload + "}"
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/api/v1/config/status" || r.Header.Get("Authorization") != "Bearer "+testToken {
					t.Error("expected authenticated status request")
				}
				_, _ = fmt.Fprint(w, body)
			}))
			t.Cleanup(srv.Close)
			cmd := ReloadCmd()
			var buf bytes.Buffer
			cmd.SetOut(&buf)
			cmd.SetErr(&buf)
			cmd.SetArgs([]string{"--status", "--api-url", srv.URL, "--api-token", testToken})
			err = cmd.Execute()
			if (err != nil) != tc.fail {
				t.Fatalf("error=%v output=%s", err, buf.String())
			}
			for _, part := range tc.want {
				if !strings.Contains(buf.String(), part) {
					t.Errorf("expected %q in %s", part, buf.String())
				}
				if part == "activity unavailable" && strings.Contains(buf.String(), "HTTP requests") {
					t.Errorf("reported untrustworthy counters: %s", buf.String())
				}
			}
		})
	}
}

func TestReloadStatusExpectedInstance(t *testing.T) {
	// A clock correction can leave the socket's start after the sample.
	// Preserve the verdict and instance comparison, suppress only that window.
	sample := time.Unix(100, 0).UTC()
	result := validReloadTestOutcome()
	result.Runtime = &proxy.RuntimeStatus{ObservedAt: sample, Mode: "balanced", Listeners: []proxy.ListenerStatus{
		{
			Listen: "127.0.0.1:8000", BoundAddress: "127.0.0.1:8000", State: "accepting",
			Activity: &proxy.ActivityStatus{Since: sample.Add(time.Second), Through: sample},
		},
		{
			Profile: "reader", Listen: "127.0.0.1:8001", BoundAddress: "127.0.0.1:8001", State: "accepting",
			Activity: &proxy.ActivityStatus{Since: sample.Add(-time.Second), Through: sample},
		},
	}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/config/status" || strings.Contains(r.RequestURI, "process") {
			t.Error("expected ordinary read-only status")
		}
		_ = json.NewEncoder(w).Encode(result)
	}))
	t.Cleanup(srv.Close)
	for _, tc := range []struct {
		args []string
		ok   bool
	}{
		{[]string{"--status", "--expect-instance", "process", "--json"}, true},
		{[]string{"--status", "--expect-instance", "previous", "--json"}, false},
		{[]string{"--status", "--expect-instance="}, false},
		{[]string{"--expect-instance", "process"}, false},
	} {
		cmd := ReloadCmd()
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetErr(&buf)
		cmd.SetArgs(append([]string{"--api-url", srv.URL, "--api-token", testToken}, tc.args...))
		err := cmd.Execute()
		if (err == nil) != tc.ok || strings.Contains(buf.String(), "canonical_policy_hash") != tc.ok {
			t.Errorf("args %v: %v, %s", tc.args, err, buf.String())
		}
		if tc.ok {
			var got proxy.ReloadOutcome
			if err := json.Unmarshal(buf.Bytes(), &got); err != nil || got.Verdict != result.Verdict || got.Runtime == nil || len(got.Runtime.Listeners) != 2 ||
				got.Runtime.Listeners[0].Activity != nil || got.Runtime.Listeners[1].Activity == nil {
				t.Errorf("expected only the consistent window: %v, %s", err, buf.String())
			}
		}
	}
}

// Drive the operator command against the daemon's own handler, so the size
// each side uses cannot drift apart unnoticed.
func TestReloadStatusOversizedRuntime(t *testing.T) {
	report := func(verdict string, padding int) proxy.ReloadOutcome {
		out := validReloadTestOutcome()
		out.Verdict = verdict
		if verdict != proxy.ReloadAccepted {
			out.Reason = "field requires attention"
		}
		out.Runtime = &proxy.RuntimeStatus{
			ObservedAt: time.Unix(100, 0).UTC(), Mode: "balanced",
			Listeners:           []proxy.ListenerStatus{{Listen: "127.0.0.1:8000", BoundAddress: "127.0.0.1:8000", State: "accepting"}},
			UnavailableProfiles: []proxy.UnavailableProfile{{Profile: "reader", Reason: "x" + strings.Repeat("x", padding)}},
		}
		return out
	}
	raw, err := json.Marshal(report(proxy.ReloadAccepted, 0))
	if err != nil {
		t.Fatal(err)
	}
	fits := maxClientResponseBytes - len(raw) - 1 // the encoder ends with a newline
	const unavailable = "runtime observations unavailable"
	for _, tc := range []struct {
		name, verdict string
		padding       int
		args          []string
		direct        bool // a responder that sends the report as is
		want, wantErr string
		runtime       bool
	}{
		{"exact fit", proxy.ReloadAccepted, fits, []string{"--json", "--expect-instance", "process"}, false, `"verdict": "accepted"`, "", true},
		{"over", proxy.ReloadAccepted, fits + 1, []string{"--json", "--expect-instance", "process"}, false, `"verdict": "accepted"`, "", false},
		{"over text", proxy.ReloadAccepted, fits + 1, nil, false, unavailable, "", false},
		{"over other instance", proxy.ReloadAccepted, fits + 1, []string{"--json", "--expect-instance", "previous"}, false, "", "different instance ID", false},
		{"over rejected", proxy.ReloadRejected, 2 * fits, []string{"--json"}, false, `"verdict": "rejected"`, "daemon config rejected", false},
		{"over uncertain", proxy.ReloadUncertain, 2 * fits, nil, false, unavailable, "daemon config uncertain", false},
		{"over unknown verdict", "new-server-verdict", 2 * fits, []string{"--json"}, false, "", "unknown daemon reload outcome", false},
		{"unbounded responder fits", proxy.ReloadAccepted, 0, []string{"--json"}, true, `"verdict": "accepted"`, "", true},
		{"unbounded responder over", proxy.ReloadAccepted, fits + 1, []string{"--json"}, true, "", "response exceeds", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := report(tc.verdict, tc.padding)
			api := proxy.NewSessionAPIHandler(proxy.SessionAPIOptions{APIToken: testToken})
			api.SetConfigControl(func() proxy.ReloadOutcome { return out }, nil)
			handler := api.HandleConfigStatus
			if tc.direct {
				handler = func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(out) }
			}
			srv := httptest.NewServer(http.HandlerFunc(handler))
			t.Cleanup(srv.Close)
			cmd := ReloadCmd()
			var stdout bytes.Buffer
			cmd.SetOut(&stdout)
			cmd.SetErr(&bytes.Buffer{})
			cmd.SetArgs(append([]string{"--status", "--api-url", srv.URL, "--api-token", testToken}, tc.args...))
			err := cmd.Execute()
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("error=%v, want %q", err, tc.wantErr)
			}
			if tc.want == "" && stdout.Len() != 0 || !strings.Contains(stdout.String(), tc.want) {
				t.Errorf("%d bytes of output, want %q", stdout.Len(), tc.want)
			}
			if strings.Contains(stdout.String(), `"runtime"`) != tc.runtime {
				t.Errorf("runtime section present=%t", !tc.runtime)
			}
		})
	}
}
