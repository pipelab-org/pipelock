// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	contractreceipt "github.com/luckyPipewrench/pipelock/internal/contract/receipt"
	"github.com/luckyPipewrench/pipelock/internal/evidencename"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
)

// Receipt kinds the harness accounts for. v2 receipts carry neither an
// ActionID nor a decision phase by design, so they are only ever attributed to
// a request through its planned destination or a retained workload key.
type receiptKind int

const (
	kindV1Intent receiptKind = iota
	kindV1Outcome
	kindV1Allow
	kindV1Block
	kindV1Other
	kindV2
	kindAEL
	kindCount
)

var kindNames = [kindCount]string{"v1_intent", "v1_outcome", "v1_allow", "v1_block", "v1_other", "v2", "ael"}

func (k receiptKind) String() string { return kindNames[k] }

const (
	scanLineLimit    = 8 * 1024 * 1024
	maxOrphanSamples = 8

	recordTypeAction   = "action_receipt"
	recordTypeEvidence = "evidence_receipt"

	verdictAllow = "allow"
	verdictBlock = "block"
)

// slotObservation is everything the recorder holds for one planned request.
type slotObservation struct {
	counts    [kindCount]int32
	actionIDs []string
	session   string
}

func (o *slotObservation) add(kind receiptKind) { o.counts[kind]++ }

func (o *slotObservation) addActionID(id string) {
	for _, existing := range o.actionIDs {
		if existing == id {
			return
		}
	}
	o.actionIDs = append(o.actionIDs, id)
}

// recorderObservation is the harness's reading of a recorder directory,
// attributed to planned requests by identity.
type recorderObservation struct {
	slots     []slotObservation
	aggregate *aggregateObservation

	// orphans are receipts for the sink that name a workload key outside the
	// plan, per kind. uncorrelatable receipts target the sink (or were
	// sanitized past recognition) but carry no usable key, so no request can
	// be assigned to them.
	orphans         [kindCount]int
	uncorrelatable  [kindCount]int
	orphanSamples   []string
	controlReceipts int
	// Secret-egress decision records form their own evidence stream, verified
	// by its separate run report. This harness only counts them; it doesn't
	// authenticate them, so the count is unverified inventory.
	egressDecisions int

	recorderFiles int
	aelFiles      int
	lastReceipt   time.Time
	latestFileMod time.Time
	nativeRuns    map[string]string
	opens         map[string]*receipt.SessionOpen
	closes        map[string]bool
	totalFiles    int
}

func newRecorderObservation(total int) *recorderObservation {
	return &recorderObservation{slots: make([]slotObservation, total), nativeRuns: make(map[string]string), opens: make(map[string]*receipt.SessionOpen), closes: make(map[string]bool)}
}

func (r *recorderObservation) slot(slot int) *slotObservation { return &r.slots[slot] }

func (r *recorderObservation) sampleOrphan(text string) {
	if len(r.orphanSamples) < maxOrphanSamples {
		r.orphanSamples = append(r.orphanSamples, text)
	}
}

type recorderScanner struct {
	plan     workload
	sinkAddr string
	obs      *recorderObservation

	// actionSlot maps a v1 ActionID to its planned request; controlIDs are
	// ActionIDs of receipts that are not request receipts (session control).
	actionSlot map[string]int
	controlIDs map[string]struct{}
	// aelIDs collects AEL activity ids so they can be attributed after every
	// v1 receipt has been read.
	aelIDs      []aelActivity
	actionRuns  map[string]string
	eventIDs    map[string]bool
	sessionRuns map[string]string
	runSessions map[string]string
	fileSession string
}

// scanRecorder reads every v1 and v2 evidence record and every native AEL
// activity under dir and attributes them to the planned requests.
func scanRecorder(dir string, plan workload, sinkAddr string) (*recorderObservation, error) {
	s := &recorderScanner{
		plan:       plan,
		sinkAddr:   sinkAddr,
		obs:        newRecorderObservation(plan.total()),
		actionSlot: make(map[string]int),
		controlIDs: make(map[string]struct{}),
		eventIDs:   make(map[string]bool),
		actionRuns: make(map[string]string),
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	err = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}
		rel, relErr := filepath.Rel(dir, path)
		if relErr != nil {
			return relErr
		}
		s.obs.totalFiles++
		base := filepath.Base(path)
		switch {
		case strings.HasPrefix(base, "evidence-") && strings.HasSuffix(base, ".jsonl"):
			session, _, ok := evidencename.Parse(base)
			if rel != base || !ok || session == "" {
				return errors.New("recorder file is outside the verified inventory")
			}
			if err := requireRegularRecorderEntry(entry); err != nil {
				return err
			}
			s.fileSession = session
			s.obs.recorderFiles++
			return s.scanFile(root, rel, path, s.evidenceLine)
		case strings.HasSuffix(base, ".jsonl") && strings.Contains(filepath.ToSlash(rel), "ael/") && strings.Contains(filepath.ToSlash(rel), "/recorders/"):
			if filepath.ToSlash(rel) != "ael/"+filepath.Base(filepath.Dir(filepath.Dir(path)))+"/recorders/pipelock.jsonl" {
				return errors.New("native AEL file is outside the verified stream")
			}
			if err := requireRegularRecorderEntry(entry); err != nil {
				return err
			}
			s.obs.aelFiles++
			return s.scanFile(root, rel, path, s.aelLine)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := s.attributeAEL(); err != nil {
		return nil, err
	}
	return s.obs, nil
}

func requireRegularRecorderEntry(entry fs.DirEntry) error {
	info, err := entry.Info()
	if err != nil {
		return fmt.Errorf("inspect recorder entry %q: %w", entry.Name(), err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("recorder entry %q is not a regular file", entry.Name())
	}
	return nil
}

func (s *recorderScanner) scanFile(root *os.Root, rel, path string, handle func(line []byte) error) error {
	f, err := root.Open(rel)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if info, statErr := f.Stat(); statErr == nil && info.ModTime().After(s.obs.latestFileMod) {
		s.obs.latestFileMod = info.ModTime()
	}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), scanLineLimit)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		if len(scanner.Bytes()) == 0 {
			continue
		}
		if err := handle(scanner.Bytes()); err != nil {
			return fmt.Errorf("%s:%d: %w", path, lineNumber, err)
		}
	}
	return scanner.Err()
}

type evidenceEnvelope struct {
	Session string          `json:"session_id"`
	Type    string          `json:"type"`
	TS      time.Time       `json:"ts"`
	Detail  json.RawMessage `json:"detail"`
}

func (s *recorderScanner) evidenceLine(line []byte) error {
	var env evidenceEnvelope
	if err := json.Unmarshal(line, &env); err != nil {
		return fmt.Errorf("envelope: %w", err)
	}
	if (env.Type == recordTypeAction || env.Type == recordTypeEvidence) && env.Session != s.fileSession {
		return errors.New("receipt session differs from recorder filename")
	}
	switch env.Type {
	case recordTypeAction:
		return s.v1Receipt(env)
	case recordTypeEvidence:
		return s.v2Receipt(env)
	}
	return nil
}

func v1Kind(phase, verdict string) receiptKind {
	switch {
	case phase == "intent":
		return kindV1Intent
	case phase == "outcome":
		return kindV1Outcome
	case phase == "" && verdict == verdictAllow:
		return kindV1Allow
	case phase == "" && verdict == verdictBlock:
		return kindV1Block
	}
	return kindV1Other
}

func (s *recorderScanner) v1Receipt(env evidenceEnvelope) error {
	var detail struct {
		ActionRecord struct {
			ActionID   string                  `json:"action_id"`
			RunNonce   string                  `json:"run_nonce"`
			Phase      string                  `json:"decision_phase"`
			Verdict    string                  `json:"verdict"`
			Target     string                  `json:"target"`
			Layer      string                  `json:"layer"`
			Method     string                  `json:"method"`
			Transport  string                  `json:"transport"`
			ActionType string                  `json:"action_type"`
			Control    *receipt.SessionControl `json:"session_control"`
		} `json:"action_record"`
		SignerKey string `json:"signer_key"`
	}
	if err := json.Unmarshal(env.Detail, &detail); err != nil {
		return fmt.Errorf("action detail: %w", err)
	}
	ar := detail.ActionRecord
	if ar.Control != nil {
		switch ar.Control.Kind {
		case receipt.SessionControlOpen:
			if ar.Control.Open != nil {
				s.obs.opens[env.Session] = ar.Control.Open
			}
		case receipt.SessionControlClose:
			s.obs.closes[env.Session] = ar.Control.Close != nil
		}
	}
	if env.Session == "" || ar.RunNonce == "" {
		return errors.New("v1 receipt lacks recorder session or native run")
	}
	if s.sessionRuns == nil {
		s.sessionRuns = make(map[string]string)
		s.runSessions = make(map[string]string)
	}
	if run, ok := s.sessionRuns[env.Session]; ok && run != ar.RunNonce {
		return errors.New("recorder session maps to multiple native runs")
	}
	if session, ok := s.runSessions[ar.RunNonce]; ok && session != env.Session {
		return errors.New("native run maps to multiple recorder sessions")
	}
	s.sessionRuns[env.Session], s.runSessions[ar.RunNonce] = ar.RunNonce, env.Session
	if run, seen := s.actionRuns[ar.ActionID]; seen && run != ar.RunNonce {
		return errors.New("ActionID maps to multiple native runs")
	}
	s.actionRuns[ar.ActionID] = ar.RunNonce
	if ar.RunNonce != "" {
		if signer, seen := s.obs.nativeRuns[ar.RunNonce]; seen && signer != detail.SignerKey {
			return errors.New("native AEL run has conflicting signers")
		}
		s.obs.nativeRuns[ar.RunNonce] = detail.SignerKey
	}
	kind := v1Kind(ar.Phase, ar.Verdict)
	switch s.classify(ar.Target) {
	case targetControl:
		if s.obs.aggregate != nil && s.obs.aggregate.actions[ar.ActionID] != nil {
			return errors.New("control ActionID also owns an aggregate action")
		}
		if _, seen := s.actionSlot[ar.ActionID]; seen {
			return errors.New("control ActionID also owns a workload request")
		}
		s.obs.controlReceipts++
		if ar.ActionID != "" {
			s.controlIDs[ar.ActionID] = struct{}{}
		}
	case targetUncorrelatable:
		s.obs.uncorrelatable[kind]++
		s.obs.sampleOrphan(kind.String() + " without a usable workload key: " + ar.Target)
	case targetAggregate:
		if err := s.observeAggregateV1(aggregateActionInput{session: env.Session, id: ar.ActionID, method: ar.Method, transport: ar.Transport, action: ar.ActionType, phase: ar.Phase, verdict: ar.Verdict, layer: ar.Layer}); err != nil {
			return err
		}
		s.noteReceiptTime(env.TS)
	case targetWorkload:
		slot, ok := s.targetSlot(ar.Target)
		key, _ := keyFromTarget(ar.Target)
		if !ok {
			s.obs.orphans[kind]++
			s.obs.sampleOrphan(kind.String() + " for key outside the plan: " + key)
			break
		}
		if _, control := s.controlIDs[ar.ActionID]; control {
			return errors.New("workload ActionID also owns a control receipt")
		}
		if ar.Method != http.MethodGet || ar.Transport != workloadTransport || ar.ActionType != string(receipt.ActionRead) || !s.matchesReceiptTarget(ar.Target, slot) {
			return errors.New("v1 workload receipt differs from the planned request shape")
		}
		if ar.ActionID == "" {
			return errors.New("workload receipt has no ActionID")
		}
		if owner, seen := s.actionSlot[ar.ActionID]; seen && owner != slot {
			return errors.New("ActionID maps to multiple workload keys")
		}
		if (kind == kindV1Intent || kind == kindV1Outcome) && ar.Verdict != verdictAllow {
			return errors.New("workload phase has an unexpected verdict")
		}
		o := s.obs.slot(slot)
		if o.session != "" && o.session != env.Session {
			return errors.New("workload key maps to multiple recorder shards")
		}
		o.session = env.Session
		o.add(kind)
		o.addActionID(ar.ActionID)
		if _, seen := s.actionSlot[ar.ActionID]; !seen {
			s.actionSlot[ar.ActionID] = slot
		}
		s.noteReceiptTime(env.TS)
	}
	return nil
}

func (s *recorderScanner) v2Receipt(env evidenceEnvelope) error {
	var detail struct {
		EventID     string                      `json:"event_id"`
		PayloadKind contractreceipt.PayloadKind `json:"payload_kind"`
		Payload     struct {
			Target        string `json:"target"`
			Transport     string `json:"transport"`
			ActionType    string `json:"action_type"`
			Verdict       string `json:"verdict"`
			WinningSource string `json:"winning_source"`
			RuleID        string `json:"rule_id"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(env.Detail, &detail); err != nil {
		return fmt.Errorf("v2 detail: %w", err)
	}
	if env.Session == "" {
		return errors.New("v2 receipt lacks recorder session")
	}
	if detail.EventID == "" || s.eventIDs[detail.EventID] {
		return errors.New("missing or duplicate v2 EventID")
	}
	s.eventIDs[detail.EventID] = true
	if detail.PayloadKind == contractreceipt.PayloadSecretEgressDecisionV1 {
		s.obs.egressDecisions++
		return nil
	}
	switch s.classify(detail.Payload.Target) {
	case targetControl:
		s.obs.controlReceipts++
	case targetUncorrelatable:
		s.obs.uncorrelatable[kindV2]++
		s.obs.sampleOrphan("v2 without a usable workload key: " + detail.Payload.Target)
	case targetAggregate:
		if (detail.PayloadKind != contractreceipt.PayloadProxyDecision && detail.PayloadKind != contractreceipt.PayloadProxyDecisionWithSpans) || detail.Payload.Transport != workloadTransport || detail.Payload.ActionType != "http_request" || detail.Payload.WinningSource != "scanner" || (detail.Payload.Verdict != verdictAllow && detail.Payload.Verdict != verdictBlock) {
			return errors.New("aggregate v2 receipt differs from the planned decision")
		}
		a := s.aggregateObservation()
		a.counts[kindV2]++
		a.v2[aggregateBucket{session: env.Session, verdict: detail.Payload.Verdict}]++
		s.noteReceiptTime(env.TS)
	case targetWorkload:
		slot, ok := s.targetSlot(detail.Payload.Target)
		key, _ := keyFromTarget(detail.Payload.Target)
		if !ok {
			s.obs.orphans[kindV2]++
			s.obs.sampleOrphan("v2 for key outside the plan: " + key)
			break
		}
		wantVerdict := verdictAllow
		if s.plan.blocked(slot) {
			wantVerdict = verdictBlock
		}
		if (detail.PayloadKind != contractreceipt.PayloadProxyDecision && detail.PayloadKind != contractreceipt.PayloadProxyDecisionWithSpans) || detail.Payload.Transport != workloadTransport || detail.Payload.ActionType != "http_request" || detail.Payload.Verdict != wantVerdict || !s.matchesReceiptTarget(detail.Payload.Target, slot) || (s.plan.destinations != nil && detail.Payload.WinningSource != "scanner") {
			// Name what the proxy decided: a client that abandons a request
			// mid-scan leaves a fail-closed block whose rule says so.
			return fmt.Errorf("v2 workload receipt differs from the planned decision: verdict %q (want %q), rule %q", detail.Payload.Verdict, wantVerdict, clipRule(detail.Payload.RuleID))
		}
		o := s.obs.slot(slot)
		if o.session != "" && o.session != env.Session {
			return errors.New("v2 workload key maps to another recorder shard")
		}
		o.session = env.Session
		o.add(kindV2)
		s.noteReceiptTime(env.TS)
	}
	return nil
}

func (s *recorderScanner) noteReceiptTime(ts time.Time) {
	if ts.After(s.obs.lastReceipt) {
		s.obs.lastReceipt = ts
	}
}

type targetClass int

const (
	targetControl targetClass = iota
	targetWorkload
	targetUncorrelatable
	targetAggregate
)

// classify decides whether a receipt target belongs to the workload. A target
// aimed at the sink with a key is a workload receipt; one aimed at the sink
// without a usable key, or sanitized to a bare marker, cannot be attributed to
// any request and is reported as uncorrelatable rather than guessed at.
func (s *recorderScanner) classify(target string) targetClass {
	if strings.HasPrefix(target, "[redacted-") {
		return targetUncorrelatable
	}
	switch target {
	case "pipelock://session/open", "pipelock://session/heartbeat", "pipelock://session/close":
		return targetControl
	}
	// Exact spelling is the new producer contract. No path, query, fragment
	// or userinfo may be hidden by a parsed-URL equality comparison.
	if s.plan.destinations != nil {
		if _, ok := s.plan.destinations.targetSlot(target, s.plan.total()); ok {
			return targetWorkload
		}
		return targetUncorrelatable
	}
	if target == "http://"+s.sinkAddr {
		return targetAggregate
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "http" || u.Host != s.sinkAddr || !workloadURLPath(u) {
		return targetUncorrelatable
	}
	key, ok := keyFromTarget(target)
	if !ok || strings.HasPrefix(key, "[redacted-") {
		return targetUncorrelatable
	}
	return targetWorkload
}

// aelPayload is the decoded payload of one native AEL activity record. The
// event id is the v1 ActionID of the action the activity describes.
type aelActivity struct{ id, run, class, direction string }

type aelPayload struct {
	Run   string `json:"run"`
	Type  string `json:"type"`
	Event struct {
		ID        string `json:"id"`
		Class     string `json:"class"`
		Direction string `json:"dir"`
	} `json:"event"`
}

func (s *recorderScanner) aelLine(line []byte) error {
	// A native AEL record is a base64url payload and a signature joined by a
	// dot; the payload carries the record type and, for an activity, the
	// ActionID of the action it describes.
	parts := strings.Split(string(line), ".")
	if len(parts) != 2 {
		return errors.New("ael record is not payload.signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("ael payload: %w", err)
	}
	var p aelPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return fmt.Errorf("ael payload: %w", err)
	}
	if p.Type == "activity" {
		s.aelIDs = append(s.aelIDs, aelActivity{id: p.Event.ID, run: p.Run, class: p.Event.Class, direction: p.Event.Direction})
	}
	return nil
}

// attributeAEL assigns each activity to the request whose v1 ActionID it
// names. An activity whose id matches neither a request nor a control receipt
// is an orphan.
func (s *recorderScanner) attributeAEL() error {
	for _, activity := range s.aelIDs {
		id := activity.id
		if run, ok := s.actionRuns[id]; ok && run != activity.run {
			return errors.New("AEL activity belongs to another native run")
		}
		if s.obs.aggregate != nil {
			if action := s.obs.aggregate.actions[id]; action != nil {
				if activity.class != string(receipt.ActionRead) || activity.direction != "in" {
					return errors.New("native aggregate activity differs from the planned action")
				}
				action.counts[kindAEL]++
				s.obs.aggregate.counts[kindAEL]++
				continue
			}
		}
		if slot, ok := s.actionSlot[id]; ok {
			if activity.class != string(receipt.ActionRead) || activity.direction != "in" {
				return errors.New("native workload activity differs from the planned action")
			}
			s.obs.slot(slot).add(kindAEL)
			continue
		}
		if _, ok := s.controlIDs[id]; ok {
			s.obs.controlReceipts++
			continue
		}
		s.obs.orphans[kindAEL]++
		s.obs.sampleOrphan("ael activity for unknown action id: " + id)
	}
	return nil
}

// maxRuleText bounds a proxy rule name quoted in an error.
const maxRuleText = 200

// clipRule bounds a proxy-supplied rule name and strips the load workload's
// fake credential, which a DLP rule may echo.
func clipRule(rule string) string {
	rule = strings.ToValidUTF8(strings.ReplaceAll(rule, fakeToken, "[redacted-value]"), "\uFFFD")
	if len(rule) > maxRuleText {
		rule = strings.ToValidUTF8(rule[:maxRuleText], "")
	}
	return rule
}
