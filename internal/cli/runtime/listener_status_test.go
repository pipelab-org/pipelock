// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testport"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

// Exercise the operator contract separately from the in-process wire types.
type routeReport struct {
	Mode           string
	Enforce        bool
	ObservedAt     time.Time `json:"observed_at"`
	DefaultProfile *struct {
		Mode    string
		Enforce *bool
	} `json:"default_profile"`
	Listeners []struct {
		Profile, Listen, State, Reason string
		BoundAddress                   string `json:"bound_address"`
		Activity                       *struct {
			Since                         time.Time
			Requests, Tunnels, WebSockets struct{ Allowed, Blocked, Unknown, Pending uint64 }
			LastDecision                  *struct {
				At                 time.Time
				Transport, Verdict string
			} `json:"last_decision"`
		}
	}
	UnavailableProfiles []struct {
		Profile, Reason string
	} `json:"unavailable_profiles"`
}

func runtimeReport(t *testing.T, s *Server) routeReport {
	t.Helper()
	raw, err := json.Marshal(s.ReloadStatus())
	if err != nil {
		t.Fatal(err)
	}
	var wire struct{ Runtime routeReport }
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	return wire.Runtime
}

func startListenerTest(t *testing.T, body string) (*Server, *syncBuffer) {
	t.Helper()
	path := writeServerTestConfig(t, "mode: balanced\n"+body)
	s, buf := newTestServerForStart(t, func(opts *ServerOpts) {
		opts.ConfigFile = path
		opts.Listen = serverTestEphemeralListen
		opts.ListenChanged = true
	})
	runJoined(t, context.Background(), s.Start, nil)
	waitForServerOutput(t, buf, "  Health:")
	testwait.For(t, 4*time.Second, s.startupNotifiedAlready, "startup after binding all declared listeners")
	return s, buf
}

func assertServing(t *testing.T, addr string, want bool) {
	t.Helper()
	d := &net.Dialer{Timeout: time.Second}
	conn, err := d.DialContext(t.Context(), "tcp", addr)
	if conn != nil {
		_ = conn.Close()
	}
	if (err == nil) != want {
		t.Fatalf("socket %s, want accepting=%v, err=%v", addr, want, err)
	}
}

type failingCloseListener struct{ net.Listener }

func (failingCloseListener) Close() error { return fmt.Errorf("close unavailable") }

func TestListenerStatusCloseRequiresObservation(t *testing.T) {
	i := new(listenerInventory)
	ln := testport.Listen(t)
	defer func() { _ = ln.Close() }()
	socket := i.track(failingCloseListener{ln}, "reader", ln.Addr().String())
	if err := socket.Close(); err == nil || socket.status.State == "closed" || socket.status.State == "bound" {
		t.Fatalf("inconclusive close reported %q", socket.status.State)
	}
}

func TestListenerStatusClosedWindow(t *testing.T) {
	i := new(listenerInventory)
	ln := testport.Listen(t)
	socket := i.track(ln, "reader", ln.Addr().String())
	socket.activity.Start()
	if err := socket.Close(); err != nil {
		t.Fatal(err)
	}
	end := i.snapshot()[0].Activity.Through
	testwait.For(t, time.Second, func() bool { return time.Now().After(end) }, "clock advanced after close")
	_ = socket.Close()
	if row := i.snapshot()[0]; row.State != listenerClosed || !row.Activity.Through.Equal(end) {
		t.Fatalf("closed socket kept reporting new observations: %+v, closed at %s", row.Activity, end)
	}
}

func TestListenerStatusOmittedInput(t *testing.T) {
	// A build without profile support can load declarations it never validates.
	// Those inputs must not become diagnostic output.
	s, buf := startListenerTest(t, "agents:\n  'bad/name':\n    listeners: ['bad://userinfo@host:1234']\n")
	r := runtimeReport(t, s)
	out := fmt.Sprint(r)
	if len(r.Listeners) != 2 || r.Listeners[1].State != "omitted" || strings.Contains(out, "bad/") || strings.Contains(out, "userinfo") || buf.contains("userinfo") || buf.contains("bad/") {
		t.Fatalf("raw invalid declarations in report: %s", out)
	}
}

func TestListenerStatusUnsupportedDefaultProfile(t *testing.T) {
	s, _ := startListenerTest(t, "agents:\n  _default:\n    mode: audit\n    enforce: false\n")
	r := runtimeReport(t, s)
	if r.Mode != "balanced" || !r.Enforce || r.DefaultProfile != nil || len(r.UnavailableProfiles) != 1 ||
		r.UnavailableProfiles[0].Profile != "_default" || r.UnavailableProfiles[0].Reason != profileBuildUnsupported {
		t.Fatalf("unsupported declaration reported as active: %+v", r)
	}
}

func TestMCPProfileUnavailableInBuild(t *testing.T) {
	checkUnavailableMCPProfile(t, "this build")
}

func checkUnavailableMCPProfile(t *testing.T, reason string) {
	t.Helper()
	path := writeServerTestConfig(t, "mode: balanced\nagents:\n  reader:\n    mode: strict\n")
	for _, tc := range []struct{ name, want string }{
		{"reader", reason},
		{"other", "unknown agent profile"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"proxy", "--config", path, "--agent", tc.name, "--", filepath.Join(t.TempDir(), "missing-child")}
			_, _, err := runMCPProxyCommandWithInput(t, args, "")
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), tc.name) {
				t.Fatalf("expected profile refusal with %q before launch, got %v", tc.want, err)
			}
		})
	}
}

func TestListenerStatusUnavailable(t *testing.T) {
	addr := testport.Addr(t)
	s, buf := startListenerTest(t, fmt.Sprintf(`agents:
  reader:
    listeners: [%q]
  source:
    source_cidrs: [192.0.2.0/24]
`, addr))
	assertServing(t, addr, false)
	report := runtimeReport(t, s)
	if len(report.Listeners) != 2 || report.ObservedAt.IsZero() || report.Mode != "balanced" || !report.Enforce {
		t.Fatalf("missing runtime listener report: %+v", report)
	}
	testwait.For(t, 3*time.Second, func() bool {
		return runtimeReport(t, s).Listeners[0].State == "accepting"
	}, "shared listener serving")
	shared, named := report.Listeners[0], report.Listeners[1]
	assertServing(t, shared.BoundAddress, true)
	if shared.BoundAddress == serverTestEphemeralListen || named.Profile != "reader" || named.Listen != addr || named.State != "omitted" || named.BoundAddress != "" || named.Reason != "build_unsupported" {
		t.Fatalf("actual and declared listeners: %+v", report)
	}
	if len(report.UnavailableProfiles) != 2 || report.UnavailableProfiles[1].Profile != "source" {
		t.Fatalf("source-only profile was lost or counted as a socket: %+v", report)
	}
	if n := strings.Count(buf.String(), "WARNING: agent_route "); n != 2 {
		t.Fatalf("expected one named listener and one source-only warning, got %d", n)
	}
	for _, part := range []string{"WARNING", addr, "reader", "source", "build_unsupported"} {
		if !buf.contains(part) {
			t.Errorf("missing startup diagnosis %q", part)
		}
	}
	s.reloadMu.Lock()
	summary := s.reloadSystemdStatusLocked()
	s.reloadMu.Unlock()
	if !strings.Contains(summary, "unavailable_listeners=1") || strings.Contains(summary, addr) || strings.Contains(summary, "reader") {
		t.Errorf("supervisor summary: %q", summary)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+shared.BoundAddress+"/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	client := http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var health map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil || resp.StatusCode != http.StatusOK || health["runtime"] != nil || health["listeners"] != nil || health["status"] != "healthy" {
		t.Fatalf("public response changed %v, %v", health, err)
	}
}

func TestListenerStatusActivity(t *testing.T) {
	s, _ := startListenerTest(t, "fetch_proxy:\n  monitoring:\n    blocklist: [api.vendor.example]\n")
	addr := runtimeReport(t, s).Listeners[0].BoundAddress
	client := http.Client{Timeout: 2 * time.Second}
	get := func(path string) int {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if get("/health") != http.StatusOK || get("/health?identity=1") != http.StatusOK {
		t.Fatal("probe failed")
	}
	initial := runtimeReport(t, s).Listeners[0].Activity
	if initial == nil || initial.Since.IsZero() || initial.Requests.Allowed != 0 || initial.Requests.Unknown != 0 || initial.LastDecision != nil {
		t.Fatalf("no quiet interval or health counted: %+v", initial)
	}
	if status := get("/fetch?url=https://api.vendor.example/catalogue"); status != http.StatusForbidden {
		t.Fatalf("configured block returned %d", status)
	}
	got := runtimeReport(t, s).Listeners[0].Activity
	if got.Requests.Blocked != 1 || got.Requests.Allowed != 0 || got.Requests.Pending != 0 || got.Requests.Unknown != 0 ||
		got.LastDecision == nil || got.LastDecision.Transport != "fetch" || got.LastDecision.Verdict != "block" || got.LastDecision.At.Before(got.Since) {
		t.Fatalf("blocked application decision: %+v", got)
	}
	raw, err := json.Marshal(s.ReloadStatus())
	if err != nil || strings.Contains(string(raw), "catalogue") || strings.Contains(string(raw), "api.vendor.example") {
		t.Fatal("activity contained request details")
	}
}
