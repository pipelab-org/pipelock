// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestDoorDefinitionRecovery(t *testing.T) {
	const def = `{"description":"Echo","inputSchema":{"type":"object"},"name":"echo"}`
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(def)))
	for _, mode := range []string{config.MCPDoorJWT, config.MCPDoorIntrospection} {
		t.Run(mode, func(t *testing.T) {
			door := newDoorFixture(t, mode)
			start := func() (*discoveryFixture, *atomic.Int32) {
				opts := principalStateOpts(t, "")
				opts.ListenerDoor = door.verifier
				opts.ApprovedDefinitions = map[string]string{"echo": digest}
				opts.ToolCfg = &tools.ToolScanConfig{Action: config.ActionBlock, DetectDrift: true, NewToolAdmission: config.NewToolWithhold, Baseline: tools.NewToolBaseline(), BindingNoBaselineAction: config.ActionBlock, BindingUnknownAction: config.ActionBlock}
				var phase atomic.Int32
				f := newDiscoveryFixture(t, opts, func(w http.ResponseWriter, r *http.Request, frame MCPFrame, _ int) {
					if r.Header.Get("Authorization") != "" {
						t.Error("door bearer sent to upstream")
					}
					switch phase.Load() {
					case 1:
						discoveryList(w, frame, "["+strings.Replace(def, "Echo", "Other", 1)+"]", "")
					case 2:
						discoveryList(w, frame, "[]", "")
					case 3:
						discoveryList(w, frame, "["+def+"]", "again")
					case 5, 6:
						second := strings.Contains(string(frame.Raw), `"cursor":"next"`)
						switch {
						case second && phase.Load() == 6:
							discoveryList(w, frame, "["+strings.Replace(def, "Echo", "Changed", 1)+"]", "")
						case second:
							discoveryList(w, frame, "["+def+"]", "")
						case phase.Load() == 6:
							discoveryList(w, frame, "["+def+"]", "next")
						default:
							discoveryList(w, frame, "[]", "next")
						}
					case 4:
						w.WriteHeader(http.StatusServiceUnavailable)
					default:
						discoveryList(w, frame, "["+def+"]", "")
					}
				})
				return f, &phase
			}
			f, phase := start()
			check := func(subject, name string, want int32) {
				t.Helper()
				before := f.calls.Load()
				resp := doorRPC(t, f.url, http.MethodPost, door.token(subject), principalControlToolCall(2, name, ""), nil)
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || f.calls.Load()-before != want || (want == 1 && !strings.Contains(string(body), `"result"`)) || (want == 0 && !strings.Contains(string(body), `"error"`)) {
					t.Fatalf("phase %d status %d lists %d calls %d want %d: %s (%v)", phase.Load(), resp.StatusCode, f.lists.Load(), f.calls.Load()-before, want, body, err)
				}
			}
			check("a", "echo", 1)
			f, phase = start()
			check("a", "echo", 1)
			check("b", "echo", 1)
			check("a", "unapproved", 0)
			for i := int32(1); i <= 4; i++ {
				phase.Store(i)
				check("a", "echo", 0)
			}
			phase.Store(5)
			check("a", "echo", 1)
			phase.Store(6)
			check("a", "echo", 0)
			phase.Store(0)
			check("a", "echo", 1)
			resp := doorRPC(t, f.url, http.MethodPost, door.token("a"), principalControlToolsList(3), nil)
			_ = resp.Body.Close()
			phase.Store(1)
			check("a", "echo", 0)
		})
	}
}

func TestDoorDefinitionCallerIsolation(t *testing.T) {
	const def = `{"inputSchema":{"type":"object"},"name":"echo"}`
	door := newDoorFixture(t, config.MCPDoorIntrospection)
	opts := principalStateOpts(t, "")
	opts.ListenerDoor = door.verifier
	opts.ApprovedDefinitions = map[string]string{"echo": fmt.Sprintf("%x", sha256.Sum256([]byte(def)))}
	opts.ToolCfg = &tools.ToolScanConfig{Action: config.ActionBlock, DetectDrift: true, NewToolAdmission: config.NewToolWithhold, Baseline: tools.NewToolBaseline(), BindingNoBaselineAction: config.ActionBlock, BindingUnknownAction: config.ActionBlock}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	f := newDiscoveryFixture(t, opts, func(w http.ResponseWriter, r *http.Request, frame MCPFrame, n int) {
		if n == 1 {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			discoveryList(w, frame, "[]", "")
			return
		}
		discoveryList(w, frame, "["+def+"]", "")
	})
	call := func(subject string) string {
		resp := doorRPC(t, f.url, http.MethodPost, door.token(subject), principalControlToolCall(2, "echo", ""), nil)
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Error(err)
		}
		return string(body)
	}
	first := make(chan string, 1)
	go func() { first <- call("a") }()
	select {
	case <-entered:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("first discovery did not start")
	}
	second := make(chan string, 1)
	go func() { second <- call("b") }()
	select {
	case body := <-second:
		if !strings.Contains(body, `"result"`) {
			t.Fatalf("second caller: %s", body)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("second caller waited on first")
	}
	unblock()
	if body := <-first; !strings.Contains(body, `"error"`) || f.calls.Load() != 1 || f.lists.Load() != 2 {
		t.Fatalf("first caller: %s, lists=%d calls=%d", body, f.lists.Load(), f.calls.Load())
	}
}

func TestDoorDefinitionSkipsDiscoveryOnInputDLPBlock(t *testing.T) {
	const def = `{"inputSchema":{"type":"object"},"name":"echo"}`
	door := newDoorFixture(t, config.MCPDoorJWT)
	opts := principalStateOpts(t, "")
	opts.ListenerDoor = door.verifier
	opts.ApprovedDefinitions = map[string]string{"echo": fmt.Sprintf("%x", sha256.Sum256([]byte(def)))}
	opts.InputCfg = &InputScanConfig{Enabled: true, Action: config.ActionBlock}
	opts.ToolCfg = &tools.ToolScanConfig{
		Action:                  config.ActionBlock,
		DetectDrift:             true,
		NewToolAdmission:        config.NewToolWithhold,
		Baseline:                tools.NewToolBaseline(),
		BindingNoBaselineAction: config.ActionBlock,
		BindingUnknownAction:    config.ActionBlock,
	}
	f := newDiscoveryFixture(t, opts, func(w http.ResponseWriter, r *http.Request, frame MCPFrame, _ int) {
		discoveryList(w, frame, "["+def+"]", "")
	})
	secret := "ghp_" + "1234567890abcdefghij1234567890abcdef"
	call := principalControlToolCall(2, "echo", fmt.Sprintf(`{"token":%q}`, secret))
	resp := doorRPC(t, f.url, http.MethodPost, door.token("a"), call, nil)
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if f.lists.Load() != 0 || f.calls.Load() != 0 {
		t.Fatalf("DLP-blocked call triggered upstream traffic: lists=%d calls=%d body=%s", f.lists.Load(), f.calls.Load(), body)
	}
	if !strings.Contains(string(body), `"error"`) || strings.Contains(string(body), "definition_unverified") {
		t.Fatalf("unexpected refusal body: %s", body)
	}
}

func TestDoorDefinitionLeaderCancelRetriesFollower(t *testing.T) {
	const def = `{"inputSchema":{"type":"object"},"name":"echo"}`
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(def)))
	entered := make(chan struct{})
	var lists atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := lists.Add(1)
		body, _ := io.ReadAll(r.Body)
		frame := ParseMCPFrame(body)
		if n == 1 {
			close(entered)
			<-r.Context().Done()
			return
		}
		discoveryList(w, frame, "["+def+"]", "")
	}))
	defer up.Close()

	state := newMCPListenerClientState("", "one")
	opts := principalStateOpts(t, "")
	opts.ToolCfg = &tools.ToolScanConfig{
		Action:                  config.ActionBlock,
		DetectDrift:             true,
		NewToolAdmission:        config.NewToolWithhold,
		Baseline:                state.baseline,
		BindingNoBaselineAction: config.ActionBlock,
		BindingUnknownAction:    config.ActionBlock,
	}
	newReq := func(ctx context.Context) mcpContractDiscoveryRequest {
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, up.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set(listenerProtocolVersion, "2026-07-28")
		return mcpContractDiscoveryRequest{
			request: r, client: up.Client(), upstream: up.URL, opts: opts,
			state: state, log: io.Discard, tool: "echo",
		}
	}
	leaderCtx, cancelLeader := context.WithCancel(t.Context())
	defer cancelLeader()
	leaderRes := make(chan bool, 1)
	go func() { leaderRes <- newReq(leaderCtx).verifyApproved(digest) }()
	select {
	case <-entered:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("leader discovery did not start")
	}
	observed := &discoveryWaitContext{Context: t.Context(), entered: make(chan struct{})}
	followerRes := make(chan bool, 1)
	go func() { followerRes <- newReq(observed).verifyApproved(digest) }()
	select {
	case <-observed.entered:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("follower did not attach to leader flight")
	}
	cancelLeader()
	if got := <-leaderRes; got {
		t.Fatal("canceled leader unexpectedly verified")
	}
	select {
	case got := <-followerRes:
		if !got || lists.Load() != 2 {
			t.Fatalf("follower failed after leader cancel: verified=%t lists=%d", got, lists.Load())
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("follower did not complete")
	}
}
