// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gobwas/ws"
	gobwasutil "github.com/gobwas/ws/wsutil"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestInventoryPaging(t *testing.T) {
	sc := testScannerForHTTP(t)
	for _, version := range []string{"2025-06-18", currentMCPVersion} {
		for _, transport := range []string{"bridge", "listener", "stdio", "sandbox", "ws", "sse"} {
			for _, tc := range []struct {
				name, next, params string
				allow              bool
			}{
				{"changed", `"next"`, `{"cursor":"next"}`, false},
				{"changed retry", `"next"`, `{}`, false},
				{"matching", `"next"`, `{"cursor":"next"}`, true},
				{"empty", `""`, `{"cursor":""}`, true},
				{"restart", `"next"`, `{}`, true},
				{"null", `null`, `{"cursor":""}`, false},
			} {
				t.Run(transport+"/"+tc.name+"/"+version, func(t *testing.T) {
					cfg := rugPullToolCfg()
					cfg.NewToolAdmission = config.NewToolWithhold
					payloads := []string{strings.Replace(newToolAdmissionBaseline, `"tools":`, `"nextCursor":`+tc.next+`,"tools":`, 1)}
					for i := 2; i <= 3; i++ {
						payloads = append(payloads, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"tools":[{"name":"item_%d","description":"Read an item.","inputSchema":{"type":"object"}}]}}`, i, i))
					}
					if strings.HasPrefix(tc.name, "changed") {
						payloads[1] = strings.NewReplacer(`"id":1`, `"id":2`, `"type":"object"`, `"type":"object","properties":{"limit":{"type":"integer"}}`).Replace(newToolAdmissionBaseline)
					}
					var requests, replies []string
					for i, params := range []string{"{}", tc.params, `{"cursor":"next"}`} {
						if version == currentMCPVersion {
							body := string(principalControlToolsList(i + 1))
							if params != "{}" {
								body = strings.Replace(body, `"_meta":`, params[1:len(params)-1]+`,"_meta":`, 1)
							}
							requests = append(requests, body)
						} else {
							requests = append(requests, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/list","params":%s}`, i+1, params))
						}
					}
					if transport == "stdio" || transport == "sandbox" || transport == "ws" {
						replies = streamInventoryPages(t, transport, MCPProxyOpts{Scanner: sc, ToolCfg: cfg}, requests, payloads)
					} else {
						srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							b, err := io.ReadAll(r.Body)
							if err != nil {
								t.Error(err)
								return
							}
							id := rugPullRequestID(string(b))
							for i, payload := range payloads {
								if id == fmt.Sprint(i+1) {
									if transport == "sse" {
										w.Header().Set("Content-Type", "text/event-stream")
										_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
									} else {
										w.Header().Set("Content-Type", "application/json")
										_, _ = w.Write([]byte(payload))
									}
									return
								}
							}
							t.Errorf("unexpected ID %q", id)
						}))
						defer srv.Close()
						if transport != "bridge" {
							url, _, _ := startListenerProxy(t, srv.URL, sc, &InputScanConfig{Enabled: true, Action: config.ActionBlock, OnParseError: config.ActionBlock}, cfg, nil)
							for _, req := range requests {
								if version == currentMCPVersion {
									_, body := mustPrincipalControlRPC(t, url, "", []byte(req))
									replies = append(replies, body)
								} else {
									replies = append(replies, rugPullPost(t, url, "", req))
								}
							}
						} else {
							var out, log bytes.Buffer
							if err := RunHTTPProxy(context.Background(), strings.NewReader(strings.Join(requests, "\n")+"\n"), &out, &log, srv.URL, nil, MCPProxyOpts{Scanner: sc, ToolCfg: cfg}); err != nil {
								t.Fatal(err)
							}
							replies = strings.Split(strings.TrimSpace(out.String()), "\n")
						}
					}
					want := "new tool withheld"
					if strings.HasPrefix(tc.name, "changed") {
						want = "drift detected"
					}
					if len(replies) != 3 || !strings.Contains(replies[0], "lookup_invoice") || strings.Contains(replies[1], "item_2") != tc.allow || (!tc.allow && !strings.Contains(replies[1], want)) || !strings.Contains(replies[2], "new tool withheld") {
						t.Fatalf("replies = %v", replies)
					}
				})
			}
		}
	}
}

func streamInventoryPages(t *testing.T, kind string, opts MCPProxyOpts, requests, payloads []string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(15*time.Second))
	defer cancel()
	var out, log lockedHTTPBuffer

	var run func(io.Reader) error
	if kind != "ws" {
		if runtime.GOOS == osWindows {
			t.Skip("fixture uses sh")
		}
		const script = `for reply do IFS= read -r request || exit 1; printf '%s\n' "$reply"; done; IFS= read -r request || exit 0`
		run = func(in io.Reader) error {
			if kind == "sandbox" {
				child := exec.CommandContext(ctx, "sh", "-c", script, "fixture")
				child.Args = append(child.Args, payloads...)
				return runProxyWithSandbox(ctx, child, child.Start, in, &out, &log, opts)
			}
			cmd := append([]string{"sh", "-c", script, "fixture"}, payloads...)
			return RunProxy(ctx, in, &out, &log, cmd, opts)
		}
	} else {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, _, _, err := ws.UpgradeHTTP(r, w)
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = conn.Close() }()
			for _, payload := range payloads {
				if _, err := gobwasutil.ReadClientMessage(conn, nil); err != nil {
					return
				}
				if err := gobwasutil.WriteServerMessage(conn, ws.OpText, []byte(payload)); err != nil {
					t.Error(err)
					return
				}
			}
			_, _ = gobwasutil.ReadClientMessage(conn, nil)
		}))
		defer srv.Close()
		run = func(in io.Reader) error { return RunWSProxy(ctx, in, &out, &log, wsURL(srv), opts) }
	}
	in, done := startPipedRunner(t, run)
	for i, req := range requests {
		if _, err := fmt.Fprintln(in, req); err != nil {
			t.Fatal(err, log.String())
		}
		testwait.For(t, 5*time.Second, func() bool { return strings.Count(out.String(), "\n") > i }, "receive inventory page")
	}
	_ = in.Close()
	awaitPipedRunner(t, done)
	return strings.Split(strings.TrimSpace(out.String()), "\n")
}

func TestInventoryPagePrincipal(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		id := rugPullRequestID(string(body))
		w.Header().Set("Content-Type", "application/json")
		if id == "1" {
			_, _ = w.Write([]byte(strings.Replace(newToolAdmissionBaseline, `"tools":`, `"nextCursor":"next","tools":`, 1)))
			return
		}
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"read_item","inputSchema":{"type":"object"}}]}}`, id)
	}))
	defer upstream.Close()
	opts := principalControlOpts(t)
	opts.ToolCfg = rugPullToolCfg()
	opts.ToolCfg.NewToolAdmission = config.NewToolWithhold
	var subject atomic.Value
	opts.ListenerPrincipalResolver = func(*http.Request) (ListenerPrincipal, error) {
		return ListenerPrincipal{Provider: "test", Subject: subject.Load().(string)}, nil
	}
	url, _ := startListenerProxyWithOpts(t, upstream.URL, opts)
	for i, tc := range []struct{ caller, want string }{{"first", "lookup_invoice"}, {"second", "read_item"}, {"first", "read_item"}} {
		subject.Store(tc.caller)
		body := principalControlToolsList(i + 1)
		if i > 0 {
			body = bytes.Replace(body, []byte(`"_meta":`), []byte(`"cursor":"next","_meta":`), 1)
		}
		_, reply := mustPrincipalControlRPC(t, url, principalStateTestBearer, body)
		if !strings.Contains(reply, tc.want) {
			t.Fatalf("caller %s: %s", tc.caller, reply)
		}
	}
}
