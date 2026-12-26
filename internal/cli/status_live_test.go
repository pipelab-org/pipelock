// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/testport"
)

const fetchHealth = `{"status":"healthy","forward_proxy_enabled":false,"tls_interception_enabled":false,"kill_switch_active":false}`

func TestStatusHistoricalSources(t *testing.T) {
	fx := newReceiptFixture(t, nil, recentAllowedLine)
	out, err := runStatusCmd(t, "--config", fx.cfgPath, "--json")
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(out), &fields); err != nil {
		t.Fatal(err)
	}
	if fields["configuration_source"] != "local-configuration" || fields["last_request_source"] != "local-audit-log" || fields["last_request"] == nil || fields["identity"] != nil {
		t.Fatalf("historical record lost its source: %s", out)
	}
	out, err = runStatusCmd(t, "--config", fx.cfgPath)
	if err != nil || !strings.Contains(out, "audit history") || !strings.Contains(out, "earlier run") {
		t.Fatalf("missing scope of last request: %v, %s", err, out)
	}
}

func TestStatusLiveDeclaredListeners(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodGet || r.RequestURI != "/health" || r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Pipelock-Agent") != "" {
			t.Error("expected only an anonymous GET /health")
		}
		_, _ = fmt.Fprint(w, fetchHealth)
	}))
	t.Cleanup(server.Close)
	shared, absent := server.Listener.Addr().String(), testport.Addr(t)
	path := writeConfig(t, fmt.Sprintf(`fetch_proxy:
  listen: %q
license_file: unavailable-to-operator
mediation_envelope:
  enabled: true
  sign: true
  signing_key_path: %q
agents:
  reader:
    listeners: [%q]
`, shared, filepath.Join(t.TempDir(), "unavailable-to-operator.key"), absent))
	out, err := runStatusCmd(t, "--live", "--config", path, "--json")
	if err == nil || cliutil.ExitCodeOf(err) != cliutil.ExitGeneral || calls.Load() != 1 {
		t.Fatalf("missing named listener should fail after checking shared, calls=%d, err=%v, out=%s", calls.Load(), err, out)
	}
	var report struct {
		Listeners []struct {
			Listen          string
			Profile         string
			Result          string
			ObservedAt      time.Time `json:"observed_at"`
			ExpectedService string    `json:"expected_service"`
		}
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if got := report.Listeners; len(got) != 2 || got[0].Listen != shared || got[0].Result != "healthy" ||
		got[0].ObservedAt.IsZero() || got[0].ExpectedService != "unverified" ||
		got[1].Listen != absent || got[1].Profile != "reader" || got[1].Result != "unreachable" {
		t.Fatalf("live observations: %s", out)
	}
	if strings.Contains(out, "last_request") || strings.Contains(out, "unavailable-to-operator") {
		t.Fatalf("included history or license data in live check: %s", out)
	}
}

func TestStatusLiveScope(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); _, _ = fmt.Fprint(w, fetchHealth) }))
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	cfg := config.Defaults()
	cfg.FetchProxy.Listen = addr
	cfg.Agents = map[string]config.AgentProfile{
		"reader": {Listeners: []string{addr, "[::ffff:" + strings.Replace(addr, ":", "]:", 1), "localhost:3456", "0.0.0.0:3456", "[::1%lo]:3456", "127.0.0.1:0", "192.0.2.1:3456", "bad://private@host:3456"}},
	}
	report := collectLiveStatus(t.Context(), cfg, "test", nil)
	if report.healthy() || calls.Load() != 1 || len(report.Listeners) != 9 {
		t.Fatalf("calls %d, listeners %d", calls.Load(), len(report.Listeners))
	}
	for i, l := range report.Listeners {
		if i < 3 && (l.Result != "healthy" || l.ObservedAt != report.Listeners[0].ObservedAt) || i >= 3 && l.Result != "skipped" {
			t.Errorf("listener %d: %+v", i, l)
		}
	}
	var out strings.Builder
	if err := report.print(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Expected service unverified") || !strings.Contains(out.String(), "Skipped") || strings.Contains(out.String(), "private") {
		t.Fatalf("unexpected report %s", out.String())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	report = collectLiveStatus(ctx, cfg, "test", nil)
	if report.Listeners[0].Result != "incomplete" || calls.Load() != 1 {
		t.Fatal("canceled check should be incomplete")
	}
	path := writeConfig(t, "fetch_proxy:\n  listen: "+addr+"\n")
	for _, arg := range []string{"--identity-agent=reader", "--identity-url=" + srv.URL} {
		if _, err := runStatusCmd(t, "--config", path, "--live", arg); cliutil.ExitCodeOf(err) != cliutil.ExitConfig || calls.Load() != 1 {
			t.Errorf("mixed identity probe: %s, %v", arg, err)
		}
	}
}

func TestStatusLiveProfileBinding(t *testing.T) {
	const ambiguityHint, retryHint = "The file declares this address more than once", "Retry after a restart"
	var calls atomic.Int32
	serve := func(code int, body string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.WriteHeader(code)
			_, _ = fmt.Fprint(w, body)
		}))
		t.Cleanup(srv.Close)
		return srv.Listener.Addr().String()
	}
	first, second, denied := serve(http.StatusOK, fetchHealth), serve(http.StatusOK, fetchHealth), serve(http.StatusForbidden, "")
	absent := testport.Addr(t)
	mapped := "[::ffff:" + strings.Replace(first, ":", "]:", 1)
	for _, tc := range []struct {
		name, shared string
		agents       map[string][]string
		// One entry per declaration: shared first, then profiles by name.
		results, bindings []string
		calls             int32
		wantErr           string
	}{
		{"shared only", first, nil, []string{"healthy"}, []string{"unverified"}, 1, ""},
		{"distinct addresses", first, map[string][]string{"reader": {second}}, []string{"healthy", "healthy"}, []string{"unverified", "unverified"}, 2, ""},
		{"shared and profile", first, map[string][]string{"reader": {first}}, []string{"healthy", "healthy"}, []string{"ambiguous", "ambiguous"}, 1, "more than one declaration"},
		{"mapped alias", first, map[string][]string{"reader": {mapped}}, []string{"healthy", "healthy"}, []string{"ambiguous", "ambiguous"}, 1, "more than one declaration"},
		{"two profiles", second, map[string][]string{"reader": {first}, "writer": {first}}, []string{"healthy", "healthy", "healthy"}, []string{"unverified", "ambiguous", "ambiguous"}, 2, "more than one declaration"},
		{"same profile twice", second, map[string][]string{"reader": {first, first}}, []string{"healthy", "healthy", "healthy"}, []string{"unverified", "ambiguous", "ambiguous"}, 2, "more than one declaration"},
		{"ambiguous and unreachable", absent, map[string][]string{"reader": {absent}}, []string{"unreachable", "unreachable"}, []string{"ambiguous", "ambiguous"}, 0, "could not confirm"},
		{"ambiguous and denied", denied, map[string][]string{"reader": {denied}}, []string{"denied", "denied"}, []string{"ambiguous", "ambiguous"}, 1, "could not confirm"},
		{"ambiguous with another failure", first, map[string][]string{"reader": {first}, "writer": {absent}}, []string{"healthy", "healthy", "unreachable"}, []string{"ambiguous", "ambiguous", "unverified"}, 1, "could not confirm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var y strings.Builder
			_, _ = fmt.Fprintf(&y, "fetch_proxy:\n  listen: %q\n", tc.shared)
			if len(tc.agents) > 0 {
				y.WriteString("agents:\n")
			}
			for name, addrs := range tc.agents {
				_, _ = fmt.Fprintf(&y, "  %s:\n    listeners: [\"%s\"]\n", name, strings.Join(addrs, `", "`))
			}
			path := writeConfig(t, y.String())
			calls.Store(0)
			out, err := runStatusCmd(t, "--live", "--config", path, "--json")
			if (err == nil) != (tc.wantErr == "") || err != nil && (cliutil.ExitCodeOf(err) != cliutil.ExitGeneral || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("err=%v, want %q", err, tc.wantErr)
			}
			if calls.Load() != tc.calls {
				t.Errorf("sent %d requests, want %d", calls.Load(), tc.calls)
			}
			var report struct {
				Listeners []struct {
					Result         string
					ProfileBinding string `json:"profile_binding"`
				}
			}
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatal(err)
			}
			if len(report.Listeners) != len(tc.results) {
				t.Fatalf("got %d declarations: %s", len(report.Listeners), out)
			}
			for i, l := range report.Listeners {
				if l.Result != tc.results[i] || l.ProfileBinding != tc.bindings[i] {
					t.Errorf("declaration %d: result=%q profile_binding=%q", i, l.Result, l.ProfileBinding)
				}
			}
			text, _ := runStatusCmd(t, "--live", "--config", path)
			for i := range tc.results {
				if want := "address=" + tc.results[i] + "  profile_binding=" + tc.bindings[i]; !strings.Contains(text, want) {
					t.Errorf("missing %q: %s", want, text)
				}
			}
			if !strings.Contains(text, "reload --status") || strings.Contains(text, retryHint) || strings.Contains(text, ambiguityHint) != strings.Contains(out, "ambiguous") {
				t.Errorf("wrong guidance: %s", text)
			}
		})
	}
}

func TestStatusLiveIncompleteBody(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"status":"healthy",`)
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Error(err)
			return
		}
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	cfg := config.Defaults()
	cfg.FetchProxy.Listen = srv.Listener.Addr().String()
	// End the budget once the client has received headers, before the
	// advertised state is complete.
	ls := probeListeners(ctx, cfg, func(net.Conn) error { cancel(); return nil })
	if len(ls) != 1 || ls[0].HTTPStatus != http.StatusOK || ls[0].Result != liveTimeout || ls[0].Health != nil {
		t.Fatalf("partial body: %+v", ls)
	}
}

func TestStatusLiveErrors(t *testing.T) {
	for _, body := range []string{"mode: [\n", "fetch_proxy:\n  listen_typo: x\n", "mode: balanced\n---\nmode: strict\n"} {
		path := writeConfig(t, body)
		if out, err := runStatusCmd(t, "-c", path, "--live"); cliutil.ExitCodeOf(err) != cliutil.ExitConfig || out != "" {
			t.Fatalf("invalid configuration: %v, %s", err, out)
		}
	}
	path := writeConfig(t, "fetch_proxy:\n  listen: "+testport.Addr(t)+"\n")
	if out, err := runStatusCmd(t, "-c", path, "--live"); err == nil || !strings.Contains(out, "No conclusive reply") {
		t.Fatalf("missing service: %v, %s", err, out)
	}
}

func TestStatusOutputErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, fetchHealth)
	}))
	t.Cleanup(srv.Close)
	healthy := writeConfig(t, "fetch_proxy:\n  listen: "+srv.Listener.Addr().String()+"\n")
	absent := writeConfig(t, "fetch_proxy:\n  listen: "+testport.Addr(t)+"\n")
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"local", []string{"-c", healthy}},
		{"local JSON", []string{"-c", healthy, "--json"}},
		{"healthy", []string{"-c", healthy, "--live"}},
		{"healthy JSON", []string{"-c", healthy, "--live", "--json"}},
		{"unreachable", []string{"-c", absent, "--live"}},
		{"unreachable JSON", []string{"-c", absent, "--live", "--json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := statusCmd()
			cmd.SetArgs(tc.args)
			cmd.SetOut(failingWriter{err: io.ErrClosedPipe})
			cmd.SetErr(io.Discard)
			if err := cmd.Execute(); !errors.Is(err, io.ErrClosedPipe) || cliutil.ExitCodeOf(err) != cliutil.ExitGeneral {
				t.Fatalf("expected output error before check result, got %v", err)
			}
		})
	}
}

func TestStatusLiveHealth(t *testing.T) {
	for _, tc := range []struct {
		name       string
		code       int
		body, want string
	}{
		{"fetch only", 200, fetchHealth, "healthy"},
		{"duplicate key", 200, strings.Replace(fetchHealth, `"status"`, `"status":"healthy","status"`, 1), "unrecognized"},
		{"trailing object", 200, fetchHealth + " {}", "unrecognized"},
		{"null flag", 200, strings.Replace(fetchHealth, "false", "null", 1), "unrecognized"},
		{"oversize", 200, fetchHealth + strings.Repeat(" ", 1<<16), "unrecognized"},
		{"wrong service", 200, "ok", "unrecognized"},
		{"missing mode", 200, `{"status":"healthy"}`, "unrecognized"},
		{"unhealthy", 503, strings.Replace(fetchHealth, "healthy", "unhealthy", 1), "unhealthy"},
		{"inconsistent", 503, fetchHealth, "unrecognized"},
		{"stopped traffic", 200, strings.Replace(fetchHealth, "active\":false", "active\":true", 1), "kill_switch_active"},
		{"denied", 403, "private detail", "denied"},
		{"redirect", 302, "", "unrecognized"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				w.Header().Set("Location", "/elsewhere")
				w.WriteHeader(tc.code)
				_, _ = fmt.Fprint(w, tc.body)
			}))
			t.Cleanup(srv.Close)
			path := writeConfig(t, "fetch_proxy:\n  listen: "+srv.Listener.Addr().String()+"\n")
			offline, err := runStatusCmd(t, "-c", path)
			if err != nil || requests.Load() != 0 || !strings.Contains(offline, "status --live") {
				t.Fatalf("offline hint missing or made a request, err=%v requests=%d", err, requests.Load())
			}
			out, err := runStatusCmd(t, "-c", path, "--live", "--json")
			if (err == nil) != (tc.want == "healthy") || requests.Load() != 1 ||
				!strings.Contains(out, `"result": "`+tc.want+`"`) || strings.Contains(out, "private detail") {
				t.Fatalf("requests=%d err=%v out=%s", requests.Load(), err, out)
			}
			guidance := map[string]string{
				liveUnknown: "Unrecognized health response", liveDenied: "Health access denied",
				"unhealthy": "active stop reasons", liveStopped: "active stop reasons",
			}
			if want, ok := guidance[tc.want]; ok {
				var report liveStatus
				if err := json.Unmarshal([]byte(out), &report); err != nil {
					t.Fatal(err)
				}
				var b strings.Builder
				if err := report.print(&b); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(b.String(), want) || strings.Contains(b.String(), "private detail") {
					t.Fatalf("missing or unsafe guidance: %s", b.String())
				}
			}
		})
	}
}
