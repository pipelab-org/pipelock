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
	writeTimedSessionAs(t, dir, priv, id, []string{testActorAlpha}, changed, requests...)
}

// writeTimedSessionAs gives the records to the named agents in turn.
func writeTimedSessionAs(t *testing.T, dir string, priv ed25519.PrivateKey, id string, actors []string, changed time.Duration, requests ...time.Duration) {
	t.Helper()
	writeEditedSession(t, dir, priv, id, actors, nil, changed, requests...)
}

// writeEditedSession lets a test change each record before it is signed.
func writeEditedSession(t *testing.T, dir string, priv ed25519.PrivateKey, id string, actors []string, edit func(*receipt.ActionRecord), changed time.Duration, requests ...time.Duration) {
	t.Helper()
	now, prev := time.Now().UTC(), receipt.GenesisHash
	var out bytes.Buffer
	if len(requests) == 0 {
		requests = []time.Duration{-changed}
	}
	for i, ago := range requests {
		ar := receipt.ActionRecord{
			Version: receipt.ActionRecordVersion, ActionID: receipt.NewActionID(), ActionType: receipt.ActionRead,
			Timestamp: now.Add(-ago.Abs()), Principal: testPrincipal, Actor: actors[i%len(actors)], Target: testTarget,
			PolicyHash: testPolicyHash, Verdict: config.ActionAllow, SessionID: id, Transport: testTransport,
			ChainPrevHash: prev, ChainSeq: uint64(i),
		}
		if ago < 0 {
			ar.SessionControl = &receipt.SessionControl{Kind: receipt.SessionControlClose, Close: &receipt.SessionClose{CloseReason: "test"}}
		}
		if edit != nil {
			edit(&ar)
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
			got, note, err := resolveSession(resolveTestEvidenceLocation(t, dir), "")
			if err != nil || got != tc.want {
				t.Fatalf("session = %q, %v, want %q", got, err, tc.want)
			}
			if !strings.Contains(note, tc.note) || !strings.Contains(note, fmt.Sprintf("%q", tc.want)) {
				t.Fatalf("note = %s", note)
			}
			// The free viewer names the session it renders and no other.
			for _, id := range []string{"a-empty-start", "m-requests", "z-old", "long-running", "stopped", "a-older", "b-newer", "good"} {
				if id != tc.want && strings.Contains(note, id) {
					t.Fatalf("note names another session %q: %s", id, note)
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

// The report refuses a recording that names two agents. Choosing one would show
// nothing, so the newest recording it can show is opened instead.
func TestViewPassesOverARecordingOfTwoAgents(t *testing.T) {
	_, priv := genKey(t)
	dir := t.TempDir()
	const hour = time.Hour
	both := []string{testActorAlpha, "agent-other"}
	writeTimedSessionAs(t, dir, priv, "two-agents", both, hour, 2*hour, hour)
	view := func() (string, string, error) {
		var stdout, stderr bytes.Buffer
		cmd := Cmd()
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)
		cmd.SetArgs([]string{"view", "--receipt-dir", dir})
		err := cmd.Execute()
		return stdout.String(), stderr.String(), err
	}
	// Single mixed recording: refusal must not claim it is rendering the session.
	page, note, err := view()
	if err == nil || strings.Contains(page, "<html") || strings.Contains(note, "rendering the only session") {
		t.Fatalf("single recording of two agents: err = %v, page = %d bytes, note = %s", err, len(page), note)
	}
	// One of the labels may be wrong, so this refusal names the agents of the
	// recording the operator opened. Only recordings passed over stay unnamed.
	if !strings.Contains(err.Error(), testActorAlpha) || !strings.Contains(err.Error(), "agent-other") {
		t.Fatalf("the refusal does not say which agents the recording names: %v", err)
	}
	writeTimedSessionAs(t, dir, priv, "two-agents-older", both, 3*hour, 4*hour, 3*hour)
	page, note, err = view()
	if err == nil || strings.Contains(page, "<html") || strings.Contains(note, "rendering only session") {
		t.Fatalf("only recordings of two agents: err = %v, page = %d bytes, note = %s", err, len(page), note)
	}
	diagnostic := note + err.Error()
	if !strings.Contains(diagnostic, "2 session(s) record more than one named agent") ||
		!strings.Contains(diagnostic, "multi-agent evidence console") ||
		strings.Contains(diagnostic, "0 could not be read") {
		t.Fatalf("automatic selection refusal was inaccurate or lacked guidance: %s", diagnostic)
	}
	for _, name := range []string{"two-agents", "two-agents-older", testActorAlpha, "agent-other"} {
		if strings.Contains(diagnostic, name) {
			t.Fatalf("automatic selection exposed %q in %s", name, diagnostic)
		}
	}
	// Mixed recordings alongside an unreadable recording must keep the doctor remedy
	// without exposing rejected recording identities.
	badShard := sessionFile(dir, "corrupt-recording")
	if err := os.WriteFile(badShard, []byte("not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	page, note, err = view()
	if err == nil || strings.Contains(page, "<html") || strings.Contains(note, "rendering only session") {
		t.Fatalf("mixed and unreadable recordings: err = %v, page = %d bytes, note = %s", err, len(page), note)
	}
	diagnostic = note + err.Error()
	if !strings.Contains(diagnostic, "2 session(s) record more than one named agent") ||
		!strings.Contains(diagnostic, "1 could not be read") ||
		!strings.Contains(diagnostic, "pipelock evidence doctor") ||
		!strings.Contains(diagnostic, "multi-agent evidence console") {
		t.Fatalf("mixed+unreadable refusal lacked counts or remedies: %s", diagnostic)
	}
	for _, name := range []string{"two-agents", "two-agents-older", "corrupt-recording", testActorAlpha, "agent-other"} {
		if strings.Contains(diagnostic, name) {
			t.Fatalf("mixed+unreadable refusal exposed %q in %s", name, diagnostic)
		}
	}
	if err := os.Remove(badShard); err != nil {
		t.Fatal(err)
	}
	writeTimedSession(t, dir, priv, "one-agent", 5*hour, 6*hour)
	page, note, err = view()
	if err != nil || !strings.Contains(page, testTarget) || strings.Contains(page+note, "agent-other") {
		t.Fatalf("err = %v, page = %d bytes, note = %s", err, len(page), note)
	}
	if !strings.Contains(note, `"one-agent"`) || !strings.Contains(note, "2 session(s) were passed over") || strings.Contains(note, "two-agents") {
		t.Fatalf("note = %s", note)
	}
}

// Pipelock cleans the labels it records, but a recording can come from elsewhere.
func TestViewQuotesAgentLabelsInARefusal(t *testing.T) {
	dir := t.TempDir()
	_, priv := genKey(t)
	writeTimedSessionAs(t, dir, priv, "edited", []string{testActorAlpha, "x\x1b[2J\r\nforged"}, time.Hour, 2*time.Hour, time.Hour)
	cmd := Cmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"view", "--receipt-dir", dir})
	err := cmd.Execute()
	if err == nil || strings.ContainsAny(err.Error(), "\x1b\r\n") || !strings.Contains(err.Error(), "forged") {
		t.Fatalf("refusal = %q, want the label quoted", err)
	}
}

func TestViewSingleUnreadableSessionDoesNotClaimRender(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(sessionFile(dir, "only-bad"), []byte("not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	cmd := Cmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"view", "--receipt-dir", dir})
	err := cmd.Execute()
	if err == nil || strings.Contains(stdout.String(), "<html") {
		t.Fatalf("single unreadable session: err = %v, html = %d bytes", err, stdout.Len())
	}
	if strings.Contains(stderr.String(), "rendering the only session") {
		t.Fatalf("stderr claimed a render on failure: %s", stderr.String())
	}
}

// Unless receipts are required, a clean WebSocket connection leaves only its
// closing receipt. A recording that holds nothing else must still be found.
func TestViewFindsARecordingOfOnlyAWebSocket(t *testing.T) {
	_, priv := genKey(t)
	dir := t.TempDir()
	const hour = time.Hour
	writeTimedSession(t, dir, priv, "older-web", 3*hour, 4*hour)
	webSocketOnly := func(ar *receipt.ActionRecord) {
		ar.Transport, ar.Layer, ar.Target = "websocket", "session_close", "wss://api.vendor.example"
	}
	writeEditedSession(t, dir, priv, "newer-websocket", []string{testActorAlpha}, webSocketOnly, hour, 2*hour)
	got, _, err := resolveSession(resolveTestEvidenceLocation(t, dir), "")
	if err != nil || got != "newer-websocket" {
		t.Fatalf("session = %q, %v, want the WebSocket recording", got, err)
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
		{"session deleted", receipt.ActionRecord{Verdict: config.ActionForward, Transport: "mcp_http_listener", Layer: "outcome", Pattern: "status=completed bytes=unknown reason=session_deleted", Target: "https://mcp.vendor.example"}, false},
		{"no stream offered", receipt.ActionRecord{Verdict: config.ActionWarn, Transport: "mcp_http_listener", Layer: "outcome", Pattern: "status=error bytes=unknown reason=upstream_error", Target: "https://mcp.vendor.example"}, false},
		{"stream disconnected", receipt.ActionRecord{Verdict: config.ActionAllow, Transport: "mcp_http_listener", Layer: "outcome", Pattern: "status=200 bytes=unknown reason=stream_cancelled", Target: "https://mcp.vendor.example"}, false},
		{"idle connection closed", receipt.ActionRecord{Verdict: config.ActionWarn, Transport: "mcp_http_listener", Layer: "outcome", Pattern: "status=cancelled bytes=unknown reason=stream_cancelled", Target: "https://mcp.vendor.example"}, false},
		{"call refused at the end", receipt.ActionRecord{Verdict: config.ActionBlock, Transport: "mcp_http_listener", Layer: "outcome", Pattern: "status=blocked bytes=0 reason=policy_blocked", Target: "https://mcp.vendor.example"}, true},
		{"web request ended", receipt.ActionRecord{Verdict: config.ActionAllow, Transport: "forward", Layer: "outcome", Target: "https://api.vendor.example"}, false},
		{"WebSocket used", receipt.ActionRecord{Verdict: config.ActionAllow, Transport: "websocket", Layer: "session_close", Target: "wss://api.vendor.example"}, true},
		{"WebSocket closed by a refusal", receipt.ActionRecord{Verdict: config.ActionBlock, Transport: "websocket", Layer: "session_close", Target: "wss://api.vendor.example"}, true},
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

	got, _, err := resolveSession(resolveTestEvidenceLocation(t, dir), "")
	if err != nil || got != "real-call" {
		t.Fatalf("session = %q, %v, want real-call", got, err)
	}
}
