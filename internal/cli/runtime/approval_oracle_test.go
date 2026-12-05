// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/deferred"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
)

// TestApprovalReachabilityProducerOracle verifies exact parity between the
// static approval-reachability classifier and the real HTTP proxy and MCP
// operator API handlers across the configuration matrix. Any future drift
// between static readiness checks and real route mounting fails this oracle.
func TestApprovalReachabilityProducerOracle(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv(config.EnvKillSwitchAPIToken, "")
	const token = "oracle-synthetic-operator-token"

	t.Run("http_proxy_session_api_matrix", func(t *testing.T) {
		for _, sessionProf := range []bool{false, true} {
			for _, withToken := range []bool{false, true} {
				for _, withBoundAgent := range []bool{false, true} {
					name := fmt.Sprintf("prof=%t/token=%t/bound=%t", sessionProf, withToken, withBoundAgent)
					t.Run(name, func(t *testing.T) {
						cfg := config.Defaults()
						cfg.ForwardProxy.Enabled = true
						cfg.Taint.Enabled = true
						cfg.Taint.Policy = config.ModeBalanced
						cfg.SessionProfiling.Enabled = sessionProf
						if withToken {
							cfg.KillSwitch.APIToken = token
						}
						if withBoundAgent {
							// Only listener or source_cidrs binding yields the
							// verified task subject a grant needs; the proxy
							// package's identity-grade oracle proves a bound
							// default or header-matched profile does not.
							cfg.Agents = map[string]config.AgentProfile{"worker": {Listeners: []string{"127.0.0.1:18081"}}}
						}

						p, err := proxy.New(cfg, audit.NewNop(), nil, nil)
						if err != nil {
							t.Fatalf("proxy.New: %v", err)
						}
						defer p.Close()

						req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/sessions/oracle-probe/task", strings.NewReader("{"))
						if withToken {
							req.Header.Set("Authorization", "Bearer "+token)
						}
						w := httptest.NewRecorder()
						p.Handler().ServeHTTP(w, req)
						// HandleTask returns 400 on malformed JSON only when the
						// task route is mounted, authenticated, and backed by an
						// active SessionManager (absent route is 404; disabled
						// profiling or missing token is 503/401).
						liveSessionAPIReady := w.Code == http.StatusBadRequest

						got := cfg.AssessApprovalReachability(config.ApprovalReachabilityContext{
							StdinIsTerminal: false,
							RuntimeSurface:  "forward_http",
						})
						if len(got) != 1 || got[0].Producer != "taint" {
							t.Fatalf("unexpected forward_http assessments: %+v", got)
						}
						wantGrantable := liveSessionAPIReady && withBoundAgent
						gotGrantable := got[0].Answerability == config.ApprovalAnswerabilityOperatorAPIGrant
						if gotGrantable != wantGrantable {
							t.Fatalf("classifier grantable=%t (%s), real proxy status=%d bound=%t (want grantable=%t)",
								gotGrantable, got[0].Answerability, w.Code, withBoundAgent, wantGrantable)
						}
					})
				}
			}
		}
	})

	t.Run("mcp_operator_api_task_and_defer_matrix", func(t *testing.T) {
		for _, sessionProf := range []bool{false, true} {
			for _, deferEnabled := range []bool{false, true} {
				for _, withListen := range []bool{false, true} {
					for _, withToken := range []bool{false, true} {
						name := fmt.Sprintf("prof=%t/defer=%t/listen=%t/token=%t", sessionProf, deferEnabled, withListen, withToken)
						t.Run(name, func(t *testing.T) {
							cfg := config.Defaults()
							cfg.Taint.Enabled = true
							cfg.Taint.Policy = config.ModeBalanced
							cfg.SessionProfiling.Enabled = sessionProf
							cfg.Defer.Enabled = deferEnabled
							cfg.MCPToolPolicy.Enabled = deferEnabled
							if deferEnabled {
								cfg.MCPToolPolicy.Rules = []config.ToolPolicyRule{{
									Name:        "defer-write",
									ToolPattern: "^write_",
									Action:      config.ActionDefer,
									ResolutionPolicy: &config.DeferResolutionPolicy{
										AllowOn: config.DeferAllowOn{Approval: true},
									},
								}}
							}
							if withListen {
								cfg.KillSwitch.APIListen = "127.0.0.1:0"
							}
							if withToken {
								cfg.KillSwitch.APIToken = token
							}

							var sessions atomic.Pointer[proxy.SessionManager]
							if cfg.SessionProfiling.Enabled || cfg.Taint.Enabled {
								sm := proxy.NewSessionManager(&cfg.SessionProfiling, nil, nil)
								defer sm.Close()
								// Mirror mcp.go:1249: operatorSessions is populated only when SessionProfiling is enabled.
								if cfg.SessionProfiling.Enabled {
									sessions.Store(sm)
								}
							}
							var deferMgr *deferred.Manager
							if deferEnabled {
								deferMgr = deferredOpTestManager(t)
							}

							var startup bytes.Buffer
							ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
							defer cancel()
							wantStartupErr := withListen && !withToken && (sessionProf || deferEnabled)
							stop, err := startMCPOperatorAPI(ctx, cfg, deferMgr, audit.NewNop(), &startup, &sessions)
							if (err != nil) != wantStartupErr {
								t.Fatalf("startMCPOperatorAPI err=%v, wantErr=%t (prof=%t defer=%t listen=%t token=%t)",
									err, wantStartupErr, sessionProf, deferEnabled, withListen, withToken)
							}
							if err != nil {
								got := cfg.AssessApprovalReachability(config.ApprovalReachabilityContext{
									StdinIsTerminal: false,
									RuntimeSurface:  "mcp_stdio",
								})
								for _, a := range got {
									if a.Answerability == config.ApprovalAnswerabilityOperatorAPIGrant {
										t.Fatalf("classifier claimed %s/%s operator_api_grantable when startMCPOperatorAPI failed: %v", a.Surface, a.Producer, err)
									}
								}
								return
							}
							defer stop()

							liveTaskReady := false
							liveDeferReady := false
							if fields := strings.Fields(startup.String()); len(fields) >= 6 {
								addr := fields[5]
								client := &http.Client{Timeout: 2 * time.Second}
								probeTask := func() bool {
									req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+"/api/v1/sessions/oracle-probe/task", strings.NewReader("{"))
									req.Header.Set("Authorization", "Bearer "+token)
									resp, reqErr := client.Do(req)
									if reqErr != nil {
										return false
									}
									_ = resp.Body.Close()
									return resp.StatusCode == http.StatusBadRequest
								}
								probeDefer := func() bool {
									req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/api/v1/deferred", nil)
									req.Header.Set("Authorization", "Bearer "+token)
									resp, reqErr := client.Do(req)
									if reqErr != nil {
										return false
									}
									_ = resp.Body.Close()
									return resp.StatusCode == http.StatusOK
								}
								liveTaskReady = probeTask()
								liveDeferReady = probeDefer()
							}

							got := cfg.AssessApprovalReachability(config.ApprovalReachabilityContext{
								StdinIsTerminal: false,
								RuntimeSurface:  "mcp_stdio",
							})
							byProducer := make(map[string]config.ApprovalSurfaceAssessment, len(got))
							for _, a := range got {
								byProducer[a.Producer] = a
							}

							gotTaskGrantable := byProducer["taint"].Answerability == config.ApprovalAnswerabilityOperatorAPIGrant
							if gotTaskGrantable != liveTaskReady {
								t.Fatalf("mcp_stdio/taint classifier=%t (%s), live /api/v1/sessions ready=%t",
									gotTaskGrantable, byProducer["taint"].Answerability, liveTaskReady)
							}
							if deferEnabled {
								gotDeferGrantable := byProducer["defer"].Answerability == config.ApprovalAnswerabilityOperatorAPIGrant
								if gotDeferGrantable != liveDeferReady {
									t.Fatalf("mcp_stdio/defer classifier=%t (%s), live /api/v1/deferred ready=%t",
										gotDeferGrantable, byProducer["defer"].Answerability, liveDeferReady)
								}
							}
						})
					}
				}
			}
		}
	})

	t.Run("audit_preset_emits_zero_approval_reachability_notices", func(t *testing.T) {
		auditPath := filepath.Join("..", "..", "..", "configs", "audit.yaml")
		cfg, err := config.Load(auditPath)
		if err != nil {
			t.Fatalf("load configs/audit.yaml: %v", err)
		}
		var buf bytes.Buffer
		emitApprovalReachabilityNotices(&buf, "  Approvals: ", cfg, config.ApprovalReachabilityContext{
			StdinIsTerminal: false,
		})
		if buf.Len() != 0 {
			t.Fatalf("configs/audit.yaml unexpectedly emitted approval reachability notices:\n%s", buf.String())
		}
	})
}
