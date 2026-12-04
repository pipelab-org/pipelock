// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"net/http"
	"testing"
)

func TestActionClassTransportStringAndOrder(t *testing.T) {
	t.Parallel()

	if got := ActionClassTransport.String(); got != "transport" {
		t.Fatalf("ActionClassTransport.String() = %q, want %q", got, "transport")
	}
	if ActionClassTransport <= ActionClassUnknown {
		t.Fatalf("ActionClassTransport (%d) must be appended after ActionClassUnknown (%d)", ActionClassTransport, ActionClassUnknown)
	}
	if isSensitiveAction(ActionClassTransport, SensitivityNormal) {
		t.Fatal("ActionClassTransport with SensitivityNormal must not be marked sensitive")
	}
}

func TestMatchesTransportHandshakeRoute(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		method      string
		scheme      string
		host        string
		escapedPath string
		rawQuery    string
		want        bool
	}{
		{
			name:        "slack_socket_mode_exact",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "slack.com",
			escapedPath: "/api/apps.connections.open",
			want:        true,
		},
		{
			name:        "slack_auth_test_exact",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "slack.com",
			escapedPath: "/api/auth.test",
			want:        true,
		},
		{
			name:        "slack_auth_test_with_query_rejected",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "slack.com",
			escapedPath: "/api/auth.test",
			rawQuery:    "team_id=T0123456789",
			want:        false,
		},
		{
			name:        "slack_socket_mode_case_insensitive_method_scheme_host",
			method:      "post",
			scheme:      "HTTPS",
			host:        "Slack.COM",
			escapedPath: "/api/apps.connections.open",
			want:        true,
		},
		{
			name:        "wrong_method_get",
			method:      http.MethodGet,
			scheme:      "https",
			host:        "slack.com",
			escapedPath: "/api/apps.connections.open",
			want:        false,
		},
		{
			name:        "wrong_scheme_http",
			method:      http.MethodPost,
			scheme:      "http",
			host:        "slack.com",
			escapedPath: "/api/apps.connections.open",
			want:        false,
		},
		{
			name:        "trailing_dot_host",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "slack.com.",
			escapedPath: "/api/apps.connections.open",
			want:        false,
		},
		{
			name:        "host_with_port",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "slack.com:443",
			escapedPath: "/api/apps.connections.open",
			want:        false,
		},
		{
			name:        "ip_literal_host",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "127.0.0.1",
			escapedPath: "/api/apps.connections.open",
			want:        false,
		},
		{
			name:        "lookalike_subdomain_host",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "slack.com.evil.example",
			escapedPath: "/api/apps.connections.open",
			want:        false,
		},
		{
			name:        "different_slack_endpoint",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "slack.com",
			escapedPath: "/api/chat.postMessage",
			want:        false,
		},
		{
			name:        "prefixed_path",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "slack.com",
			escapedPath: "/v1/api/apps.connections.open",
			want:        false,
		},
		{
			name:        "suffixed_path",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "slack.com",
			escapedPath: "/api/apps.connections.open/",
			want:        false,
		},
		{
			name:        "percent_encoded_path",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "slack.com",
			escapedPath: "/api/apps.connections.%6fpen",
			want:        false,
		},
		{
			name:        "backslash_in_path",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "slack.com",
			escapedPath: `/api\apps.connections.open`,
			want:        false,
		},
		{
			name:        "double_slash_path",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "slack.com",
			escapedPath: "//api/apps.connections.open",
			want:        false,
		},
		{
			name:        "dot_segment_path",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "slack.com",
			escapedPath: "/api/./apps.connections.open",
			want:        false,
		},
		{
			name:        "dotdot_segment_path",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "slack.com",
			escapedPath: "/api/../api/apps.connections.open",
			want:        false,
		},
		{
			name:        "trailing_dot_segment",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "slack.com",
			escapedPath: "/api/apps.connections.open/.",
			want:        false,
		},
		{
			name:        "trailing_dotdot_segment",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "slack.com",
			escapedPath: "/api/apps.connections.open/..",
			want:        false,
		},
		{
			name:        "non_empty_query",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "slack.com",
			escapedPath: "/api/apps.connections.open",
			rawQuery:    "x=1",
			want:        false,
		},
		{
			name:        "encoded_space_query",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "slack.com",
			escapedPath: "/api/apps.connections.open",
			rawQuery:    "%20",
			want:        false,
		},
		{
			name:        "empty_host_and_path",
			method:      http.MethodPost,
			scheme:      "https",
			host:        "",
			escapedPath: "",
			want:        false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := MatchesTransportHandshakeRoute(tc.method, tc.scheme, tc.host, tc.escapedPath, tc.rawQuery); got != tc.want {
				t.Fatalf("MatchesTransportHandshakeRoute(%q, %q, %q, %q, %q) = %v, want %v",
					tc.method, tc.scheme, tc.host, tc.escapedPath, tc.rawQuery, got, tc.want)
			}
		})
	}
}

func TestClassifyHTTPActionWithOptions_TransportHandshake(t *testing.T) {
	t.Parallel()

	protected := []string{"*/api/*", "*apps.connections.open*"}
	elevated := []string{"/api/*"}

	tests := []struct {
		name       string
		method     string
		targetPath string
		opts       ClassificationOptions
		wantClass  ActionClass
		wantSens   ActionSensitivity
		wantConf   bool
	}{
		{
			name:       "slack_handshake_ignores_protected_and_elevated_paths",
			method:     http.MethodPost,
			targetPath: "/api/apps.connections.open",
			opts: ClassificationOptions{
				FailSafe:    true,
				Scheme:      "https",
				Host:        "slack.com",
				EscapedPath: "/api/apps.connections.open",
			},
			wantClass: ActionClassTransport,
			wantSens:  SensitivityNormal,
			wantConf:  true,
		},
		{
			name:       "custom_transport_handshake_route_uses_same_matcher",
			method:     http.MethodPost,
			targetPath: "/v1/socket/open",
			opts: ClassificationOptions{
				FailSafe:    true,
				Scheme:      "https",
				Host:        "api.vendor.example",
				EscapedPath: "/v1/socket/open",
				TransportHandshakes: []TransportHandshakeRoute{
					{
						Method: http.MethodPost,
						Scheme: "https",
						Host:   "api.vendor.example",
						Path:   "/v1/socket/open",
					},
				},
			},
			wantClass: ActionClassTransport,
			wantSens:  SensitivityNormal,
			wantConf:  true,
		},
		{
			name:       "custom_route_rejects_ip_literal_host",
			method:     http.MethodPost,
			targetPath: "/v1/socket/open",
			opts: ClassificationOptions{
				Scheme:      "https",
				Host:        "127.0.0.1",
				EscapedPath: "/v1/socket/open",
				TransportHandshakes: []TransportHandshakeRoute{
					{
						Method: http.MethodPost,
						Scheme: "https",
						Host:   "127.0.0.1",
						Path:   "/v1/socket/open",
					},
				},
			},
			wantClass: ActionClassPublish,
			wantSens:  SensitivityNormal,
			wantConf:  true,
		},
		{
			name:       "chat_postMessage_stays_publish",
			method:     http.MethodPost,
			targetPath: "/api/chat.postMessage",
			opts: ClassificationOptions{
				Scheme:      "https",
				Host:        "slack.com",
				EscapedPath: "/api/chat.postMessage",
			},
			wantClass: ActionClassPublish,
			wantSens:  SensitivityProtected,
			wantConf:  true,
		},
		{
			name:       "query_present_stays_publish",
			method:     http.MethodPost,
			targetPath: "/api/apps.connections.open",
			opts: ClassificationOptions{
				Scheme:      "https",
				Host:        "slack.com",
				EscapedPath: "/api/apps.connections.open",
				RawQuery:    "x=1",
			},
			wantClass: ActionClassPublish,
			wantSens:  SensitivityProtected,
			wantConf:  true,
		},
		{
			name:       "body_present_stays_publish",
			method:     http.MethodPost,
			targetPath: "/api/apps.connections.open",
			opts: ClassificationOptions{
				RequestBody: true,
				Scheme:      "https",
				Host:        "slack.com",
				EscapedPath: "/api/apps.connections.open",
			},
			wantClass: ActionClassPublish,
			wantSens:  SensitivityProtected,
			wantConf:  true,
		},
		{
			name:       "http_scheme_stays_publish",
			method:     http.MethodPost,
			targetPath: "/api/apps.connections.open",
			opts: ClassificationOptions{
				Scheme:      "http",
				Host:        "slack.com",
				EscapedPath: "/api/apps.connections.open",
			},
			wantClass: ActionClassPublish,
			wantSens:  SensitivityProtected,
			wantConf:  true,
		},
		{
			name:       "trailing_dot_host_stays_publish",
			method:     http.MethodPost,
			targetPath: "/api/apps.connections.open",
			opts: ClassificationOptions{
				Scheme:      "https",
				Host:        "slack.com.",
				EscapedPath: "/api/apps.connections.open",
			},
			wantClass: ActionClassPublish,
			wantSens:  SensitivityProtected,
			wantConf:  true,
		},
		{
			name:       "other_host_stays_publish",
			method:     http.MethodPost,
			targetPath: "/api/apps.connections.open",
			opts: ClassificationOptions{
				Scheme:      "https",
				Host:        "api.vendor.example",
				EscapedPath: "/api/apps.connections.open",
			},
			wantClass: ActionClassPublish,
			wantSens:  SensitivityProtected,
			wantConf:  true,
		},
		{
			name:       "prefixed_path_stays_publish",
			method:     http.MethodPost,
			targetPath: "/v2/api/apps.connections.open",
			opts: ClassificationOptions{
				Scheme:      "https",
				Host:        "slack.com",
				EscapedPath: "/v2/api/apps.connections.open",
			},
			wantClass: ActionClassPublish,
			wantSens:  SensitivityProtected,
			wantConf:  true,
		},
		{
			name:       "percent_encoded_path_stays_publish",
			method:     http.MethodPost,
			targetPath: "/api/apps.connections.open",
			opts: ClassificationOptions{
				Scheme:      "https",
				Host:        "slack.com",
				EscapedPath: "/api/apps.connections.%6fpen",
			},
			wantClass: ActionClassPublish,
			wantSens:  SensitivityProtected,
			wantConf:  true,
		},
		{
			name:       "dot_segment_path_stays_publish",
			method:     http.MethodPost,
			targetPath: "/api/apps.connections.open",
			opts: ClassificationOptions{
				Scheme:      "https",
				Host:        "slack.com",
				EscapedPath: "/api/./apps.connections.open",
			},
			wantClass: ActionClassPublish,
			wantSens:  SensitivityProtected,
			wantConf:  true,
		},
		{
			name:       "userinfo_present_stays_publish",
			method:     http.MethodPost,
			targetPath: "/api/apps.connections.open",
			opts: ClassificationOptions{
				Scheme:      "https",
				Host:        "slack.com",
				EscapedPath: "/api/apps.connections.open",
				HasUserinfo: true,
			},
			wantClass: ActionClassPublish,
			wantSens:  SensitivityProtected,
			wantConf:  true,
		},
		{
			name:       "omitted_scheme_and_host_preserves_publish",
			method:     http.MethodPost,
			targetPath: "/api/apps.connections.open",
			opts:       ClassificationOptions{},
			wantClass:  ActionClassPublish,
			wantSens:   SensitivityProtected,
			wantConf:   true,
		},
		{
			name:       "put_method_stays_publish",
			method:     http.MethodPut,
			targetPath: "/api/apps.connections.open",
			opts: ClassificationOptions{
				Scheme:      "https",
				Host:        "slack.com",
				EscapedPath: "/api/apps.connections.open",
			},
			wantClass: ActionClassPublish,
			wantSens:  SensitivityProtected,
			wantConf:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := ClassifyHTTPActionWithOptions(tc.method, tc.targetPath, protected, elevated, tc.opts)
			if got.Class != tc.wantClass || got.Sensitivity != tc.wantSens || got.Confident != tc.wantConf {
				t.Fatalf("ClassifyHTTPActionWithOptions() = %+v, want Class=%s Sensitivity=%s Confident=%v",
					got, tc.wantClass, tc.wantSens, tc.wantConf)
			}
		})
	}
}

func TestPolicyMatrixEvaluateWithOptions_ActionClassTransport(t *testing.T) {
	t.Parallel()

	for _, profile := range []string{"balanced", "strict"} {
		for _, level := range []TaintLevel{TaintTrusted, TaintExternalUntrusted, TaintExternalHostile} {
			name := profile + "_" + level.String()
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				pm := PolicyMatrix{Profile: profile}
				got := pm.EvaluateWithOptions(level, ActionClassTransport, SensitivityNormal, AuthorityUserBroad, PolicyEvaluateOptions{
					FailSafeClassification:  true,
					ClassificationConfident: true,
					CheckTaskPermission:     true,
					TaskPermissionMatched:   false,
				})
				if got.Decision != PolicyAllow || got.Reason != TaintSafeTransportHandshakeReason {
					t.Fatalf("EvaluateWithOptions(%s, %s) = %+v, want allow/%s",
						profile, level, got, TaintSafeTransportHandshakeReason)
				}
			})
		}
	}

	t.Run("low_confidence_with_failsafe_does_not_bypass_hostile_task_check", func(t *testing.T) {
		t.Parallel()
		pm := PolicyMatrix{Profile: "balanced"}
		got := pm.EvaluateWithOptions(TaintExternalHostile, ActionClassTransport, SensitivityNormal, AuthorityUserBroad, PolicyEvaluateOptions{
			FailSafeClassification:  true,
			ClassificationConfident: false,
			CheckTaskPermission:     true,
			TaskPermissionMatched:   false,
		})
		if got.Decision != PolicyAsk || got.Reason != TaskPermissionRequired {
			t.Fatalf("low-confidence transport under hostile = %+v, want ask/%s", got, TaskPermissionRequired)
		}
	})
}
