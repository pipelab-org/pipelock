// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/ael"
	"github.com/luckyPipewrench/pipelock/internal/evidencename"
	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/verification"
)

// ReceiptShardSet owns the fixed v1 emitters of one signed group. It is
// constructed before traffic and never grows a shard after publication.
type ReceiptShardSet struct {
	open         ReceiptGroupOpen
	openHash     string
	emitters     []*Emitter
	metrics      MetricsSink
	recorder     *recorder.Recorder
	signer       ed25519.PrivateKey
	next         atomic.Uint64
	ready        atomic.Bool
	previous     *receiptGroupPredecessor
	verifiers    map[string]*groupCloseVerifier
	verification *groupSegmentWorker
}

// OpenInitialReceiptShardSet publishes an initial group's signed membership,
// durable gates and session opens. The caller owns rec and must close it if
// any startup step fails. Successor groups require a separate transition
// ceremony; this entry point refuses to pretend an existing group is initial.
func OpenInitialReceiptShardSet(template EmitterConfig, base string, count, processIndex int) (*ReceiptShardSet, error) {
	return openReceiptShardSet(template, base, count, processIndex, false, nil)
}

// PrepareInitialReceiptShardSet publishes membership and gates but defers the
// signed session opens until Activate. Guard uses this while it waits for the
// child enforcement proof that supplies the effective policy hash.
func PrepareInitialReceiptShardSet(template EmitterConfig, base string, count, processIndex int) (*ReceiptShardSet, error) {
	return openReceiptShardSet(template, base, count, processIndex, true, nil)
}

type receiptGroupPredecessor struct {
	ceremony                 *startupGroupVerification
	incomingTransitionProved bool
	open                     ReceiptGroupOpen
	openHash                 string
	closeHash                string
	heads                    []ReceiptGroupPredecessor
	incomplete               bool
}

// TrustedGroupSignerKeys is the signer set supplied by the running configuration.
func TrustedGroupSignerKeys(template EmitterConfig) ([]string, error) {
	if len(template.PrivKey) != ed25519.PrivateKeySize {
		return nil, errors.New("receipt group requires a signing key")
	}
	trusted := []string{hex.EncodeToString(template.PrivKey.Public().(ed25519.PublicKey))}
	for _, key := range template.PriorSignerKeys {
		if !groupSigner(key) {
			return nil, errors.New("receipt group prior signer key is invalid")
		}
		trusted = append(trusted, key)
	}
	return trusted, nil
}

// OpenSuccessorReceiptShardSet starts a new signed group after verifying the
// predecessor's complete close or its signed prefix. An incomplete predecessor
// remains incomplete, and its successor cannot admit traffic before the
// transition binds every verified prefix head and needed recovery seal.
func OpenSuccessorReceiptShardSet(template EmitterConfig, base string, count, processIndex int, previousGroupID string) (*ReceiptShardSet, error) {
	return prepareSuccessorReceiptShardSet(template, base, count, processIndex, previousGroupID, false)
}

// PrepareSuccessorReceiptShardSet publishes the successor binding before a
// Guard child supplies its enforcement policy hash. Activate opens the signed
// shard sessions after that proof is available.
func PrepareSuccessorReceiptShardSet(template EmitterConfig, base string, count, processIndex int, previousGroupID string) (*ReceiptShardSet, error) {
	return prepareSuccessorReceiptShardSet(template, base, count, processIndex, previousGroupID, true)
}

func prepareSuccessorReceiptShardSet(template EmitterConfig, base string, count, processIndex int, previousGroupID string, deferOpen bool) (*ReceiptShardSet, error) {
	if template.Recorder == nil {
		return nil, errors.New("receipt group successor requires a persistent recorder")
	}
	trusted, err := TrustedGroupSignerKeys(template)
	if err != nil {
		return nil, err
	}
	terminal, found, err := FindTerminalReceiptGroup(template.Recorder.Dir(), base, trusted)
	if err != nil {
		return nil, err
	}
	if !found || terminal != previousGroupID {
		return nil, errors.New("receipt group predecessor changed before successor publication")
	}
	previous, err := loadClosedGroupPredecessorWithOptions(template.Recorder.Dir(), previousGroupID, trusted, template.StartupVerification)
	if err != nil {
		return nil, err
	}
	return openReceiptShardSet(template, base, count, processIndex, deferOpen, previous)
}

func loadClosedGroupPredecessor(dir, groupID string, trusted []string) (*receiptGroupPredecessor, error) {
	return loadClosedGroupPredecessorWithOptions(dir, groupID, trusted, verification.Options{})
}

func loadClosedGroupPredecessorWithOptions(dir, groupID string, trusted []string, options verification.Options) (*receiptGroupPredecessor, error) {
	name, err := ReceiptGroupFileName(groupID, "open")
	if err != nil {
		return nil, err
	}
	raw, err := readBoundedGroupFile(dir, name)
	if err != nil {
		return nil, err
	}
	open, err := UnmarshalReceiptGroupOpen(raw, trusted)
	if err != nil {
		return nil, err
	}
	if open.PreviousGroupID != "" {
		transitionName, _ := ReceiptGroupFileName(groupID, "transition")
		if _, err := os.Lstat(filepath.Join(dir, transitionName)); errors.Is(err, os.ErrNotExist) {
			return nil, missingGroupTransitionError(groupID, err)
		}
		priorName, _ := ReceiptGroupFileName(open.PreviousGroupID, "open")
		priorRaw, err := readBoundedGroupFile(dir, priorName)
		if err != nil {
			return nil, err
		}
		if _, err := UnmarshalReceiptGroupOpen(priorRaw, trusted); err != nil {
			return nil, err
		}
	}
	ceremony, err := newStartupGroupVerification(dir, trusted, options)
	if checkErr := options.Check(); checkErr != nil {
		return nil, fmt.Errorf("receipt group startup verification canceled: %w", checkErr)
	}
	if err != nil {
		if recorder.IsEvidenceUnavailable(err) {
			return nil, fmt.Errorf("receipt group predecessor could not be verified; fix access to the evidence directory and restart: %w", err)
		}
		return nil, fmt.Errorf("receipt group predecessor is not complete: %w", err)
	}
	ceremony.manifests[name] = raw
	verified := verifyReceiptGroupWithContext(dir, groupID, trusted, nil, ceremony)
	if checkErr := options.Check(); checkErr != nil {
		return nil, fmt.Errorf("receipt group startup verification canceled: %w", checkErr)
	}
	if verified.Verdict != GroupValid && verified.Verdict != GroupIncomplete {
		return nil, fmt.Errorf("receipt group predecessor is not complete: %w", verified.predecessorError())
	}
	// A predecessor that could not be read, or changed while it was read, has
	// not been shown to be a crashed group. Stop before publishing anything so
	// a transient read failure never becomes durable successor state.
	if verified.readIncomplete {
		return nil, fmt.Errorf("receipt group predecessor could not be verified; fix access to the evidence directory and restart: %w", verified.predecessorError())
	}
	// An incomplete successor may have crashed after its shard opens but before
	// publishing its incoming transition. It cannot become a predecessor until
	// that signed link exists, even though its own close is legitimately absent.
	if open.PreviousGroupID != "" {
		if err := verifyReceiptGroupTransitionWithContext(dir, open, verified.OpenManifestSHA, trusted, ceremony); err != nil {
			return nil, fmt.Errorf("receipt group predecessor transition: %w", err)
		}
	}
	if verified.Verdict == GroupIncomplete {
		closeName, _ := ReceiptGroupFileName(groupID, "close")
		if _, err := os.Lstat(filepath.Join(filepath.Clean(dir), closeName)); !errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("receipt group predecessor has an invalid close manifest")
		}
	}
	if open.BaseSession == "" {
		return nil, errors.New("receipt group predecessor has no base session")
	}
	prev := &receiptGroupPredecessor{ceremony: ceremony, incomingTransitionProved: open.PreviousGroupID == "" || ceremony.transitions[verified.OpenManifestSHA], open: open, openHash: verified.OpenManifestSHA, closeHash: verified.CloseManifestSHA, incomplete: verified.Verdict == GroupIncomplete}
	prev.heads = make([]ReceiptGroupPredecessor, len(open.Shards))
	for i := range prev.heads {
		if prev.incomplete {
			continue // Verified after successor session opens, before transition.
		}
		head, err := verifyGroupShardHeadUsing(dir, open, verified.OpenManifestSHA, i, ceremony)
		if err != nil {
			return nil, err
		}
		prev.heads[i] = ReceiptGroupPredecessor{ShardIndex: i, SessionID: head.SessionID, FinalChainSeq: head.FinalChainSeq, FinalChainHash: head.FinalChainHash}
	}
	if err := ceremony.check(); err != nil {
		return nil, err
	}
	return prev, nil
}

func openReceiptShardSet(template EmitterConfig, base string, count, processIndex int, deferOpen bool, previous *receiptGroupPredecessor) (*ReceiptShardSet, error) {
	rec := template.Recorder
	if rec == nil || rec.IsNop() || rec.Dir() == "" || len(template.PrivKey) != ed25519.PrivateKeySize {
		return nil, errors.New("receipt group requires a persistent signed recorder")
	}
	if count < 2 || count > 32 || processIndex < 0 || processIndex >= count {
		return nil, errors.New("receipt group requires 2 to 32 shards and a valid process index")
	}
	// One coordinator per run. A nil value would otherwise become a private
	// ceiling inside each shard, and filling one stream would leave the others open.
	if template.NativeCapacity == nil {
		template.NativeCapacity = ael.NewCapacity(0)
	}
	if err := evidencename.ValidateOperatorSessionID(base); err != nil {
		return nil, fmt.Errorf("receipt group base session: %w", err)
	}
	signerKey := hex.EncodeToString(template.PrivKey.Public().(ed25519.PublicKey))
	if rec.SigningKeyHex() != signerKey {
		return nil, errors.New("receipt group signer differs from recorder checkpoint signer")
	}
	if previous == nil {
		files, err := os.ReadDir(rec.Dir())
		if err != nil {
			return nil, fmt.Errorf("inventory receipt groups: %w", err)
		}
		for _, file := range files {
			if strings.HasPrefix(file.Name(), "receipt-group-") {
				return nil, errors.New("existing receipt group requires successor transition")
			}
		}
	} else if previous.open.BaseSession != base {
		return nil, errors.New("receipt group successor base differs from predecessor")
	}
	var groupBytes [16]byte
	if _, err := rand.Read(groupBytes[:]); err != nil {
		return nil, fmt.Errorf("mint receipt group ID: %w", err)
	}
	groupID := hex.EncodeToString(groupBytes[:])
	sessions := make([]string, count)
	shards := make([]ReceiptGroupShard, count)
	for i := range sessions {
		session, err := recorder.NewRunSessionID(base)
		if err != nil {
			return nil, fmt.Errorf("mint receipt group session %d: %w", i, err)
		}
		sessions[i] = session
		shards[i] = ReceiptGroupShard{ShardIndex: i, SessionID: sessions[i]}
	}
	if err := rec.AcquireGroupSessions(sessions); err != nil {
		return nil, fmt.Errorf("acquire receipt group sessions: %w", err)
	}
	trusted, err := TrustedGroupSignerKeys(template)
	if err != nil {
		return nil, err
	}
	terminal, found, err := FindTerminalReceiptGroup(rec.Dir(), base, trusted)
	if err != nil {
		return nil, fmt.Errorf("recheck receipt group predecessor under ownership: %w", err)
	}
	if previous == nil && found || previous != nil && (!found || terminal != previous.open.GroupID) {
		return nil, errors.New("receipt group predecessor changed before successor publication")
	}
	opening := ReceiptGroupOpen{
		GroupID: groupID, BaseSession: base, ShardCount: count,
		ProcessShardIndex: processIndex, Shards: shards,
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if previous != nil {
		opening.PreviousGroupID = previous.open.GroupID
		opening.PreviousOpenManifestSHA256 = previous.openHash
	}
	open, err := SignReceiptGroupOpen(opening, template.PrivKey)
	if err != nil {
		return nil, fmt.Errorf("sign receipt group opening: %w", err)
	}
	name, err := ReceiptGroupFileName(groupID, "open")
	if err != nil {
		return nil, err
	}
	if previous != nil && previous.ceremony != nil {
		previous.ceremony.successor = &ReceiptShardSet{open: open, emitters: make([]*Emitter, len(open.Shards)), previous: previous}
		if !previous.incomingTransitionProved {
			return nil, errors.New("receipt group predecessor transition has not been proved")
		}
		if err := previous.ceremony.check(); err != nil {
			return nil, err
		}
	}
	if previous != nil && previous.ceremony != nil {
		c := previous.ceremony
		if err := c.pinPublicationDirectories(previous); err != nil {
			return nil, err
		}
		c.publicationInputs, err = fingerprintPublicationInputs(rec.Dir(), c.successor, false)
		if err != nil {
			return nil, err
		}
		c.publicationArtifacts, err = fingerprintPublicationInputs(rec.Dir(), c.successor, true)
		if err != nil {
			return nil, err
		}
		// Full-directory check remains authoritative until the opening is published.
		if err := c.check(); err != nil {
			return nil, err
		}
	}
	openHash, err := PublishReceiptGroupArtifact(rec.Dir(), name, open)
	if err != nil {
		return nil, fmt.Errorf("publish receipt group opening: %w", err)
	}
	if previous != nil && previous.ceremony != nil {
		previous.ceremony.published = true
	}
	set := &ReceiptShardSet{open: open, openHash: openHash, emitters: make([]*Emitter, count), metrics: template.Metrics, recorder: rec, signer: slices.Clone(template.PrivKey), previous: previous}
	set.verifiers = make(map[string]*groupCloseVerifier, count)
	for i, session := range sessions {
		chain, err := newGroupShardVerifier(open, openHash, i)
		if err != nil {
			return nil, err
		}
		set.verifiers[session] = &groupCloseVerifier{chain: chain, files: make(map[string]verifiedGroupFile)}
	}
	set.verification = newGroupSegmentWorker(context.Background(), rec.Dir(), set.verifiers, template.Notices)
	if err := rec.SetGroupFileVerifier(set.verification.register, set.verification.finish); err != nil {
		_ = set.verification.finish()
		return nil, fmt.Errorf("install receipt group segment verification: %w", err)
	}
	for i, session := range sessions {
		binding := ptrGroupBinding(open, openHash, i)
		gateJSON, err := json.Marshal(binding)
		if err != nil {
			return nil, fmt.Errorf("marshal receipt group shard %d gate: %w", i, err)
		}
		// The gate is generated by this opener; only the shard session is
		// content. Validate-or-fail, never redacted.
		scan, err := rec.BindLifecycleContent(groupGateProducer, gateJSON)
		if err != nil {
			return nil, fmt.Errorf("validate receipt group shard %d gate: %w", i, err)
		}
		outer, _ := recorder.GroupGateOuter(gateJSON)
		gate := recorder.Entry{
			SessionID: session, Type: outer.Type,
			EventKind: outer.EventKind,
			Summary:   outer.Summary, Detail: json.RawMessage(gateJSON),
		}
		if err := rec.RecordGroupGateWithScan(gate, scan); err != nil {
			return nil, fmt.Errorf("record receipt group shard %d gate: %w", i, err)
		}
	}
	for i, session := range sessions {
		binding := ptrGroupBinding(open, openHash, i)
		cfg := template
		cfg.Session = session
		cfg.GroupBinding = binding
		cfg.PriorSignerKeys = nil
		emitter := NewEmitter(cfg)
		if emitter == nil || emitter.InitError() != nil {
			if emitter == nil {
				return nil, fmt.Errorf("initialize receipt group shard %d: no emitter", i)
			}
			return nil, fmt.Errorf("initialize receipt group shard %d: %w", i, emitter.InitError())
		}
		if !deferOpen {
			if err := emitter.EmitSessionOpen(); err != nil {
				return nil, fmt.Errorf("open receipt group shard %d: %w", i, err)
			}
		}
		set.emitters[i] = emitter
	}
	if previous != nil && previous.ceremony != nil {
		previous.ceremony.successor = set
	}
	if !deferOpen {
		if err := set.publishTransition(); err != nil {
			return nil, err
		}
	}
	if !deferOpen {
		set.verification.activate()
	}
	return set, nil
}

// Activate signs every prepared session open with a policy hash obtained after
// construction. A partial failure leaves an incomplete group on disk; callers
// must refuse traffic and cannot retry it as a fresh initial group.
func (s *ReceiptShardSet) Activate(configHash string) error {
	if s == nil {
		return errors.New("receipt group is nil")
	}
	// Every shard stamps the hash on every receipt. Validate it with each
	// shard's retained content before any shard opens, so a refusal writes no
	// partial group.
	for i, emitter := range s.emitters {
		if emitter == nil {
			return fmt.Errorf("receipt group shard %d has no emitter", i)
		}
		if err := emitter.ValidateConfigHash(configHash); err != nil {
			return fmt.Errorf("receipt group shard %d: %w", i, err)
		}
	}
	for i, emitter := range s.emitters {
		emitter.UpdateConfigHash(configHash)
		if err := emitter.EmitSessionOpen(); err != nil {
			return fmt.Errorf("open receipt group shard %d: %w", i, err)
		}
	}
	if err := s.publishTransition(); err != nil {
		return err
	}
	s.verification.activate()
	return nil
}

// publishTransition runs only after every successor opening is durable. No
// request can be admitted until this method succeeds and construction (or
// Activate for Guard) returns to the caller.
func (s *ReceiptShardSet) publishTransition() error {
	if s.previous == nil {
		s.ready.Store(true)
		return nil
	}
	if _, err := s.writeTransition(s.recorder.Dir()); err != nil {
		return err
	}
	s.ready.Store(true)
	return nil
}

func (s *ReceiptShardSet) writeTransition(dir string) (string, error) {
	previous := s.previous
	if previous.ceremony != nil {
		previous.ceremony.successor = s
		if err := previous.ceremony.refreshIncomplete(previous); err != nil {
			return "", err
		}
		if err := previous.ceremony.check(); err != nil {
			return "", err
		}
	}
	if previous.incomplete {
		for i, shard := range previous.open.Shards {
			head, err := verifyGroupShardPrefixUsing(dir, previous.open, previous.openHash, i, previous.ceremony)
			if err != nil {
				return "", fmt.Errorf("verify predecessor shard %d: %w", i, err)
			}
			claim := ReceiptGroupPredecessor{ShardIndex: i, SessionID: shard.SessionID, FinalChainSeq: head.seq, FinalChainHash: head.hash}
			if head.torn {
				request := linkRequest{dir: dir, self: s.open.Shards[i%len(s.open.Shards)].SessionID, privKey: s.signer, now: time.Now().UTC(), signerKeys: []string{previous.open.SignerKey, s.open.SignerKey}}
				var seal *RecoverySeal
				var err error
				if previous.ceremony == nil {
					seal, err = publishRecoverySeal(request, shard.SessionID)
				} else {
					seal, err = previous.ceremony.publishRecovery(request, shard.SessionID)
				}
				if err != nil {
					return "", fmt.Errorf("seal predecessor shard %d: %w", i, err)
				}
				if err := verifyRecoveryBindingUsing(dir, *seal, []string{previous.open.SignerKey, s.open.SignerKey}, previous.ceremony); err != nil {
					return "", fmt.Errorf("verify predecessor seal %d: %w", i, err)
				}
				raw, err := readClaimBytes(filepath.Join(dir, ChainLinkFileName(shard.SessionID)))
				if err != nil {
					return "", err
				}
				digest := sha256.Sum256(raw)
				claim.RecoverySealSHA256 = hex.EncodeToString(digest[:])
			}
			previous.heads[i] = claim
		}
	}
	if previous.ceremony != nil {
		if err := previous.ceremony.check(); err != nil {
			return "", err
		}
	}
	transition, err := SignReceiptGroupTransition(ReceiptGroupTransition{
		NewGroupID: s.open.GroupID, NewOpenManifestSHA256: s.openHash,
		PreviousGroupID: previous.open.GroupID, PreviousOpenManifestSHA256: previous.openHash,
		PreviousCloseManifestSHA256: previous.closeHash, Predecessors: previous.heads,
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}, s.open, previous.open, s.openHash, previous.openHash, previous.closeHash, s.signer)
	if err != nil {
		return "", fmt.Errorf("sign receipt group transition: %w", err)
	}
	openName, _ := ReceiptGroupFileName(s.open.GroupID, "open")
	if _, hash, err := readTopologicalGroupOpen(dir, openName, []string{s.open.SignerKey}); err != nil || hash != s.openHash {
		return "", fmt.Errorf("%w: successor opening changed before transition", recorder.ErrEvidenceChanged)
	}
	name, _ := ReceiptGroupFileName(s.open.GroupID, "transition")
	hash, err := PublishReceiptGroupArtifact(dir, name, transition)
	if err != nil {
		return "", fmt.Errorf("publish receipt group transition: %w", err)
	}
	if previous.incomplete {
		s.recorder.SubmitGroupWitness(previous.open.GroupID, hash, evidencewitness.Unsealed)
	}
	previous.ceremony = nil
	return hash, nil
}

// Opening returns a copy of the signed membership and its published digest.
func (s *ReceiptShardSet) Opening() (ReceiptGroupOpen, string) {
	if s == nil {
		return ReceiptGroupOpen{}, ""
	}
	copyOpen := s.open
	copyOpen.Shards = slices.Clone(s.open.Shards)
	return copyOpen, s.openHash
}

// ProcessEmitter is reserved for lifecycle records that are not associated
// with a request. It does not consume an admission slot.
func (s *ReceiptShardSet) ProcessEmitter() *Emitter {
	if s == nil || s.open.ProcessShardIndex < 0 || s.open.ProcessShardIndex >= len(s.emitters) {
		return nil
	}
	return s.emitters[s.open.ProcessShardIndex]
}

// Emitters returns the immutable shard order from the signed opening. Runtime
// lifecycle code uses it to heartbeat and seal every shard before closing the
// group, while process-only records still use ProcessEmitter.
func (s *ReceiptShardSet) Emitters() []*Emitter {
	if s == nil {
		return nil
	}
	return slices.Clone(s.emitters)
}

// PublishClose finalizes every owned recorder shard, verifies each sealed
// on-disk head, and durably publishes one complete group close. A failure
// leaves the opening without a close and must not be retried as complete.
// Callers first emit each shard's signed session_close and transcript root.
func (s *ReceiptShardSet) PublishClose() (string, error) {
	if s == nil || s.recorder == nil {
		return "", errors.New("receipt group has no owned recorder")
	}
	fresh := make(map[string]ReceiptGroupShardHead)
	s.verification.prepareClose(func(session string) error {
		for i, shard := range s.open.Shards {
			if shard.SessionID != session {
				continue
			}
			head, err := VerifyGroupShardHead(s.recorder.Dir(), s.open, s.openHash, i)
			if err == nil {
				err = s.verification.checkInventory(session)
			}
			if err != nil {
				return fmt.Errorf("close receipt group shard %d: %w", i, err)
			}
			fresh[session] = head
			return nil
		}
		return errors.New("receipt group verifier has no matching shard")
	})
	if err := s.recorder.FinalizeGroupSessions(); err != nil {
		return "", fmt.Errorf("finalize receipt group: %w", err)
	}
	heads := make([]ReceiptGroupShardHead, len(s.open.Shards))
	for i := range heads {
		if head, ok := fresh[s.open.Shards[i].SessionID]; ok {
			heads[i] = head
			continue
		}
		v := s.verifiers[s.open.Shards[i].SessionID]
		if v == nil {
			return "", errors.New("receipt group has no verified shard state")
		}
		head, err := v.head(s.recorder.Dir())
		if err != nil {
			return "", fmt.Errorf("close receipt group shard %d: %w", i, err)
		}
		heads[i] = head
	}
	closed, err := SignReceiptGroupClose(ReceiptGroupClose{
		GroupID: s.open.GroupID, OpenManifestSHA256: s.openHash,
		Shards: heads, ClosedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}, s.open, s.openHash, s.signer)
	if err != nil {
		return "", err
	}
	name, err := ReceiptGroupFileName(s.open.GroupID, "close")
	if err != nil {
		return "", err
	}
	hash, err := PublishReceiptGroupArtifact(s.recorder.Dir(), name, closed)
	if err == nil {
		s.recorder.SubmitGroupWitness(s.open.GroupID, hash, evidencewitness.Closed)
	}
	return hash, err
}

// ShardCount returns the immutable number of writers in this group.
func (s *ReceiptShardSet) ShardCount() int {
	if s == nil {
		return 0
	}
	return len(s.emitters)
}

// MarkUnhealthy makes a shard failure visible to every admission path. A
// required group cannot keep writing to surviving shards as if complete.
func (s *ReceiptShardSet) MarkUnhealthy(err error) {
	if s == nil || err == nil {
		return
	}
	for _, emitter := range s.emitters {
		if emitter != nil {
			emitter.MarkUnhealthy(err)
		}
	}
}

// Admit selects a shard exactly once. Callers copy the returned options to
// outcome and failure paths rather than drawing again for the same action.
func (s *ReceiptShardSet) Admit(opts EmitOpts) EmitOpts {
	if s == nil || !s.ready.Load() || len(s.emitters) == 0 || opts.ShardSelected {
		return opts
	}
	opts.ShardIndex = s.open.Shards[(s.next.Add(1)-1)%uint64(len(s.emitters))].ShardIndex
	opts.ShardSelected = true
	return opts
}

// AdmitNative selects a shard and reserves space before admitting a unit.
func (s *ReceiptShardSet) AdmitNative(opts EmitOpts, records int) (EmitOpts, error) {
	opts = s.Admit(opts)
	e, err := s.selectedEmitter(opts)
	if err != nil {
		return opts, err
	}
	return e.AdmitNative(opts, records)
}

func (s *ReceiptShardSet) selectedEmitter(opts EmitOpts) (*Emitter, error) {
	if s == nil || !s.ready.Load() {
		return nil, errors.New("receipt group transition is not ready for admission")
	}
	if !opts.ShardSelected || opts.ShardIndex < 0 || opts.ShardIndex >= len(s.emitters) || s.emitters[opts.ShardIndex] == nil {
		return nil, errors.New("receipt group shard was not selected at admission")
	}
	return s.emitters[opts.ShardIndex], nil
}

// SelectedEmitter returns the v1 writer for an admission-time shard choice.
// Paired v2 writers use the same index without copying the full shard slice
// on every decision.
func (s *ReceiptShardSet) SelectedEmitter(opts EmitOpts) (*Emitter, error) {
	return s.selectedEmitter(opts)
}

// Emit writes to the already selected shard and refuses absent selections.
func (s *ReceiptShardSet) Emit(opts EmitOpts) error {
	emitter, err := s.selectedEmitter(opts)
	if err != nil {
		s.recordSelectionFailure()
		return err
	}
	return emitter.Emit(opts)
}

// EmitDurable is the required-mode counterpart of Emit.
func (s *ReceiptShardSet) EmitDurable(opts EmitOpts) error {
	emitter, err := s.selectedEmitter(opts)
	if err != nil {
		s.recordSelectionFailure()
		return err
	}
	return emitter.EmitDurable(opts)
}

func (s *ReceiptShardSet) recordSelectionFailure() {
	if s != nil && s.metrics != nil {
		s.metrics.RecordEmitFailure(FailReasonUnavailable)
	}
}
