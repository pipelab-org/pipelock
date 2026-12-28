// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/evidenceview"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func sessionFile(dir, id string) string {
	return filepath.Join(dir, "evidence-"+id+"-000000.jsonl")
}

// ageSession makes a recording look last written some time ago.
func ageSession(t *testing.T, dir, id string, ago time.Duration) {
	t.Helper()
	at := time.Now().Add(-ago)
	if err := os.Chtimes(sessionFile(dir, id), at, at); err != nil {
		t.Fatal(err)
	}
}

// writeTimedSession writes a recording whose records happened at the given
// ages. A negative request age means the record is a session start or stop.
func writeTimedSession(t *testing.T, dir string, priv ed25519.PrivateKey, id string, changed time.Duration, requests ...time.Duration) {
	t.Helper()
	now, prev := time.Now().UTC(), receipt.GenesisHash
	var out bytes.Buffer
	if len(requests) == 0 {
		requests = []time.Duration{-changed}
	}
	for i, ago := range requests {
		ar := receipt.ActionRecord{
			Version: receipt.ActionRecordVersion, ActionID: receipt.NewActionID(), ActionType: receipt.ActionRead,
			Timestamp: now.Add(-ago.Abs()), Principal: testPrincipal, Actor: testActorAlpha, Target: testTarget,
			PolicyHash: testPolicyHash, Verdict: config.ActionAllow, SessionID: id, Transport: testTransport,
			ChainPrevHash: prev, ChainSeq: uint64(i),
		}
		if ago < 0 {
			ar.SessionControl = &receipt.SessionControl{Kind: receipt.SessionControlClose, Close: &receipt.SessionClose{CloseReason: "test"}}
		}
		r, err := receipt.Sign(ar, priv)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := receipt.ReceiptHash(r)
		if err != nil {
			t.Fatal(err)
		}
		detail, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		line, err := json.Marshal(recorder.Entry{
			Version: 1, Sequence: uint64(i), Timestamp: ar.Timestamp, SessionID: id, Type: "action_receipt",
			Transport: testTransport, Summary: "test", Detail: json.RawMessage(detail), PrevHash: prev, Hash: hash,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(&out, "%s\n", line)
		prev = hash
	}
	if err := os.WriteFile(sessionFile(dir, id), out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	ageSession(t, dir, id, changed)
}

func TestViewPicksTheMostRecentRequest(t *testing.T) {
	_, priv := genKey(t)
	const hour = time.Hour
	for _, tc := range []struct {
		name  string
		setup func(dir string)
		want  string
		note  string
	}{
		{"later start without a request does not win", func(dir string) {
			writeTimedSession(t, dir, priv, "a-empty-start", 1*hour)
			writeTimedSession(t, dir, priv, "m-requests", 3*hour, 4*hour)
			writeTimedSession(t, dir, priv, "z-old", 8*hour, 9*hour)
		}, "m-requests", "most recent recorded request"},
		{"later write with an older request does not win", func(dir string) {
			writeTimedSession(t, dir, priv, "long-running", 1*hour, 9*hour, -1*hour)
			writeTimedSession(t, dir, priv, "stopped", 2*hour, 3*hour)
		}, "stopped", "most recent recorded request"},
		{"restored file time cannot hide a newer request", func(dir string) {
			writeTimedSession(t, dir, priv, "normal", 2*hour, 3*hour)
			writeTimedSession(t, dir, priv, "restored", 9*hour, hour)
		}, "restored", "most recent recorded request"},
		{"read limit does not turn a close into a request", func(dir string) {
			ages := make([]time.Duration, evidenceview.DashboardReceiptReadLimit+1)
			ages[0] = 9 * hour
			for i := 1; i < len(ages); i++ {
				ages[i] = -hour
			}
			writeTimedSession(t, dir, priv, "long", hour, ages...)
			writeTimedSession(t, dir, priv, "short", 2*hour, 3*hour)
		}, "short", "automatic selection is incomplete"},
		{"no request anywhere", func(dir string) {
			writeTimedSession(t, dir, priv, "a-older", 5*hour)
			writeTimedSession(t, dir, priv, "b-newer", 1*hour)
		}, "b-newer", "no request was found"},
		{"unreadable recording is not picked over a readable one", func(dir string) {
			writeTimedSession(t, dir, priv, "a-older", 5*hour)
			if err := os.WriteFile(sessionFile(dir, "bad"), []byte("not json\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "a-older", "1 session(s) could not be read"},
		{"unreadable recording is reported", func(dir string) {
			writeTimedSession(t, dir, priv, "good", 3*hour, 3*hour)
			if err := os.WriteFile(sessionFile(dir, "bad"), []byte("not json\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "good", "1 session(s) could not be read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.setup(dir)
			var note bytes.Buffer
			cmd := Cmd()
			cmd.SetErr(&note)
			got, err := resolveSession(cmd, resolveTestEvidenceLocation(t, dir), "")
			if err != nil || got != tc.want {
				t.Fatalf("session = %q, %v, want %q", got, err, tc.want)
			}
			if !strings.Contains(note.String(), tc.note) || !strings.Contains(note.String(), fmt.Sprintf("%q", tc.want)) {
				t.Fatalf("note = %s", note.String())
			}
			// The free viewer names the session it renders and no other.
			for _, id := range []string{"a-empty-start", "m-requests", "z-old", "long-running", "stopped", "a-older", "b-newer", "good"} {
				if id != tc.want && strings.Contains(note.String(), id) {
					t.Fatalf("note names another session %q: %s", id, note.String())
				}
			}
		})
	}
}

func TestViewAutoSelectionRefusesWhenAllRecordingsAreUnreadable(t *testing.T) {
	dir := t.TempDir()
	for _, id := range []string{"first", "second"} {
		if err := os.WriteFile(sessionFile(dir, id), []byte("not json\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	cmd := Cmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"view", "--receipt-dir", dir})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "no readable sessions found") {
		t.Fatalf("Execute error = %v", err)
	}
	if strings.Contains(stdout.String(), "<html") || strings.Contains(stderr.String(), "rendering only session") {
		t.Fatal("auto selection reported a winner for unreadable recordings")
	}
}

// Every proxy start adds a file, so the folder outgrows the dashboard's
// directory limit. Both the choice and the page must still work then.
func TestViewReadsEveryRecordingInAWellUsedFolder(t *testing.T) {
	_, priv := genKey(t)
	dir := t.TempDir()
	const wanted = "wanted"
	writeTimedSession(t, dir, priv, wanted, time.Hour, time.Hour)
	writeTimedSession(t, dir, priv, "older", 5*time.Hour, 2*time.Hour)
	ageSession(t, dir, wanted, 4*time.Hour) // the starts below all changed later
	for i := range recorder.MaxEvidenceReadDirectoryEntries + 1 {
		if err := os.WriteFile(sessionFile(dir, fmt.Sprintf("start-%d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{nil, {"--session", "older"}, {"--session", wanted}} {
		var stdout, stderr bytes.Buffer
		cmd := Cmd()
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)
		cmd.SetArgs(append([]string{"view", "--receipt-dir", dir}, args...))
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(stdout.String(), testTarget) || strings.Contains(stderr.String(), "incomplete") {
			t.Fatalf("%v: page holds the request = %t, note = %s", args, strings.Contains(stdout.String(), testTarget), stderr.String())
		}
		if args == nil && (!strings.Contains(stderr.String(), `"`+wanted+`"`) || !strings.Contains(stderr.String(), "1 session(s) whose files changed longest ago were not checked")) {
			t.Fatalf("note = %s", stderr.String())
		}
	}
}

func TestIsRequest(t *testing.T) {
	for _, tc := range []struct {
		name string
		ar   receipt.ActionRecord
		want bool
	}{
		{"web request", receipt.ActionRecord{Verdict: config.ActionAllow, Transport: "forward", Target: "https://api.vendor.example"}, true},
		{"tool call", receipt.ActionRecord{Verdict: config.ActionAllow, Transport: "mcp_stdio", Target: "read_file"}, true},
		{"client opening", receipt.ActionRecord{Verdict: config.ActionAllow, Transport: "mcp_stdio", Target: "initialize"}, false},
		{"client initialized notification forwarded", receipt.ActionRecord{Verdict: config.ActionForward, Transport: "mcp_stdio", Target: "notifications/initialized"}, false},
		{"client initialized notification warned", receipt.ActionRecord{Verdict: config.ActionWarn, Transport: "mcp_http_upstream", Target: "notifications/initialized"}, true},
		{"client initialized notification blocked", receipt.ActionRecord{Verdict: config.ActionBlock, Transport: "mcp_stdio", Target: "notifications/initialized"}, true},
		{"client listing tools", receipt.ActionRecord{Verdict: config.ActionAllow, Transport: "mcp_http_upstream", Target: "tools/list"}, false},
		{"connection opened", receipt.ActionRecord{Verdict: config.ActionForward, Transport: "mcp_ws", Layer: "mcp_transport_admission", Target: "wss://api.vendor.example"}, false},
		{"connection refused", receipt.ActionRecord{Verdict: config.ActionBlock, Transport: "mcp_ws", Layer: "mcp_transport_admission", Target: "wss://api.vendor.example"}, true},
		{"refused opening", receipt.ActionRecord{Verdict: config.ActionBlock, Transport: "mcp_stdio", Target: "initialize"}, true},
		{"session record", receipt.ActionRecord{Verdict: config.ActionAllow, SessionControl: &receipt.SessionControl{}}, false},
	} {
		if got := isRequest(tc.ar); got != tc.want {
			t.Errorf("%s: %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestLatestActivityVanishedCandidatesAreUnreadable(t *testing.T) {
	dir := t.TempDir()
	location, err := recorder.ResolveEvidenceLocation(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	best, gaps, err := latestActivity(location, []string{"archived-first", "archived-second"})
	if err == nil || gaps.unread != 2 {
		t.Fatalf("vanished candidates must refuse selection: selected=%q unread=%d err=%v", best.id, gaps.unread, err)
	}
}

func TestLatestActivityNonRegularShardDoesNotWinSelection(t *testing.T) {
	dir := t.TempDir()
	_, priv := genKey(t)
	writeTimedSession(t, dir, priv, "older", 2*time.Hour, 2*time.Hour)
	writeTimedSession(t, dir, priv, "newer", time.Hour, time.Hour)
	location, err := recorder.ResolveEvidenceLocation(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	// The shard appeared after location resolution. A symlink has the same
	// non-regular inventory treatment as a named pipe.
	if err := os.Symlink("missing", filepath.Join(dir, "evidence-newer-000001.jsonl")); err != nil {
		t.Skipf("could not create fixture symlink: %v", err)
	}
	best, gaps, err := latestActivity(location, []string{"older", "newer"})
	if err != nil || best.id != "older" || gaps.unread != 1 {
		t.Fatalf("want older selected and newer unreadable: selected=%q unread=%d err=%v", best.id, gaps.unread, err)
	}
}

func TestRenderSessionRefusesRecordingGoneAfterSelection(t *testing.T) {
	dir := t.TempDir()
	_, priv := genKey(t)
	writeTimedSession(t, dir, priv, "older", 2*time.Hour, 2*time.Hour)
	writeTimedSession(t, dir, priv, "newer", time.Hour, time.Hour)
	loc, err := recorder.ResolveEvidenceLocation(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	best, _, err := latestActivity(loc, []string{"older", "newer"})
	if err != nil || best.id != "newer" {
		t.Fatalf("selection: best=%q err=%v", best.id, err)
	}
	shards, err := filepath.Glob(filepath.Join(dir, "evidence-newer-*.jsonl"))
	if err != nil || len(shards) == 0 {
		t.Fatalf("shards: %v, %v", shards, err)
	}
	for _, shard := range shards {
		if err := os.Remove(shard); err != nil {
			t.Fatal(err)
		}
	}
	html, err := renderSessionHTML(loc, best.id, nil, "")
	if err == nil || len(html) != 0 {
		t.Fatalf("render after deleting all selected shards returned %d HTML bytes and error %v", len(html), err)
	}
}

func TestViewSkipsForwardedMCPInitializedNotification(t *testing.T) {
	dir := t.TempDir()
	_, priv := genKey(t)
	writeTimedSession(t, dir, priv, "real-call", 2*time.Hour, 2*time.Hour)

	now := time.Now().UTC()
	ar := receipt.ActionRecord{
		Version: receipt.ActionRecordVersion, ActionID: receipt.NewActionID(), ActionType: receipt.ActionUnclassified,
		Timestamp: now.Add(-time.Hour), Principal: testPrincipal, Actor: testActorAlpha, Target: "notifications/initialized",
		PolicyHash: testPolicyHash, Verdict: config.ActionForward, SessionID: "idle-handshake", Transport: "mcp_stdio",
		ChainPrevHash: receipt.GenesisHash, ChainSeq: 0,
	}
	r, err := receipt.Sign(ar, priv)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := receipt.ReceiptHash(r)
	if err != nil {
		t.Fatal(err)
	}
	detail, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(recorder.Entry{
		Version: 1, Sequence: 0, Timestamp: ar.Timestamp, SessionID: "idle-handshake", Type: "action_receipt",
		Transport: "mcp_stdio", Summary: "handshake", Detail: json.RawMessage(detail), PrevHash: receipt.GenesisHash, Hash: hash,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sessionFile(dir, "idle-handshake"), append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	ageSession(t, dir, "idle-handshake", time.Hour)

	var note bytes.Buffer
	cmd := Cmd()
	cmd.SetErr(&note)
	got, err := resolveSession(cmd, resolveTestEvidenceLocation(t, dir), "")
	if err != nil || got != "real-call" {
		t.Fatalf("session = %q, %v, want real-call", got, err)
	}
}

func TestLastRequestTimeMCPStreamOutcomes(t *testing.T) {
	requestTime := time.Now()
	outcomeTime := requestTime.Add(time.Minute)
	request := receipt.ActionRecord{Timestamp: requestTime, Target: "office_hours", Transport: "mcp_stdio"}
	admission := receipt.ActionRecord{
		ActionID: "stream", Transport: "mcp_ws", Method: "WS", Target: "wss://mcp.vendor.example",
		Layer: transportAdmissionLayer, Verdict: config.ActionForward,
	}
	for _, tc := range []struct {
		name, verdict, pattern string
		paired                 bool
		want                   time.Time
	}{
		{"normal cancellation", config.ActionWarn, "status=cancelled bytes=unknown reason=stream_cancelled", true, requestTime},
		{"normal completion", config.ActionForward, "status=completed bytes=unknown reason=stream_completed", true, requestTime},
		{"dial error", config.ActionWarn, "status=error bytes=unknown reason=upstream_handshake_failed", true, outcomeTime},
		{"incomplete", config.ActionWarn, "status=incomplete bytes=unknown reason=incomplete", true, outcomeTime},
		{"policy block", config.ActionWarn, "status=blocked bytes=unknown reason=policy_blocked", true, outcomeTime},
		{"unknown", config.ActionWarn, "status=unknown bytes=unknown reason=complete", true, outcomeTime},
		{"unpaired cancellation", config.ActionWarn, "status=cancelled bytes=unknown reason=stream_cancelled", false, outcomeTime},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outcome := admission
			outcome.Timestamp, outcome.Layer = outcomeTime, "outcome"
			outcome.Verdict, outcome.Pattern = tc.verdict, tc.pattern
			if !tc.paired {
				outcome.ActionID = "other"
			}
			receipts := []receipt.Receipt{{ActionRecord: request}, {ActionRecord: admission}, {ActionRecord: outcome}}
			if got := lastRequestTime(receipts); !got.Equal(tc.want) {
				t.Fatalf("last request = %v, want %v", got, tc.want)
			}
		})
	}
}
