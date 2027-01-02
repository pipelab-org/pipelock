// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/evidencename"
	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

type ReceiptGroupVerdict string

const (
	GroupValid      ReceiptGroupVerdict = "GROUP_VALID"
	GroupIncomplete ReceiptGroupVerdict = "GROUP_INCOMPLETE"
	GroupInvalid    ReceiptGroupVerdict = "GROUP_INVALID"
)

// ReceiptGroupResult reports whether a whole named group, rather than one
// surviving shard, is complete. An unpinned signer cannot earn GROUP_VALID.
type ReceiptGroupResult struct {
	GroupID          string               `json:"group_id"`
	BaseSession      string               `json:"base_session,omitempty"`
	Verdict          ReceiptGroupVerdict  `json:"verdict"`
	OpenManifestSHA  string               `json:"open_manifest_sha256,omitempty"`
	CloseManifestSHA string               `json:"close_manifest_sha256,omitempty"`
	ShardCount       int                  `json:"shard_count"`
	Error            string               `json:"error,omitempty"`
	WitnessHead      evidencewitness.Head `json:"-"`
	WitnessMembers   []string             `json:"-"`
	// cause is the error behind Error. Startup refusal wraps it so a
	// sentinel survives the public string.
	cause error
	// readIncomplete marks GROUP_INCOMPLETE that came from evidence that
	// could not be read or changed during verification, as opposed to a
	// group that crashed before its close. Only the latter can be a
	// successor's predecessor.
	readIncomplete bool
}

// setReadError keeps unavailable evidence distinct from a stable invalid group.
func (r *ReceiptGroupResult) setReadError(err error) {
	r.Error = err.Error()
	r.cause = err
	if recorder.IsEvidenceUnavailable(err) {
		r.Verdict = GroupIncomplete
		r.readIncomplete = true
	}
}

// predecessorError is the refusal a successor startup returns. The stored
// cause keeps wrapped sentinels; a public string is all that remains otherwise.
func (r ReceiptGroupResult) predecessorError() error {
	if r.cause != nil {
		return r.cause
	}
	return errors.New(r.Error)
}

// VerifyReceiptGroup checks the exact published manifests and every claimed
// closed shard with bounded per-shard memory. It returns a verdict rather than
// making an incomplete group look like a valid single session.
func VerifyReceiptGroup(dir, groupID string, trusted []string) ReceiptGroupResult {
	return verifyReceiptGroupUntil(dir, groupID, trusted, nil)
}

func verifyReceiptGroupUntil(dir, groupID string, trusted []string, canceled func() error) ReceiptGroupResult {
	if err := recorder.RefuseReceiptDirectory(dir); err != nil {
		result := ReceiptGroupResult{GroupID: groupID, Verdict: GroupInvalid}
		result.setReadError(err)
		return result
	}
	return verifyReceiptGroupScoped(dir, groupID, trusted, groupVerifyScope{canceled: canceled})
}

// ErrReceiptGroupUnavailable means part of a group could not be read, so
// verification reached no verdict. It names no file, session or cause.
var ErrReceiptGroupUnavailable = errors.New("receipt group could not be read")

// VerifyClosedGroupMember checks a session against the complete signed
// group in dir. The first entry only locates the group. The walk must
// supply the entire member, including that first entry. Cancellation takes
// effect between shards.
func VerifyClosedGroupMember(ctx context.Context, dir string, first recorder.Entry, trusted []string, walk func(func(recorder.Entry) error) error) error {
	if walk == nil {
		return errors.New("receipt group member is empty")
	}
	gate, ok, err := groupGateFromFirstEntry(first)
	if err != nil || !ok {
		return errors.New("invalid receipt group gate")
	}
	result := verifyReceiptGroupUntil(dir, gate.GroupID, trusted, ctx.Err)
	if err := ctx.Err(); err != nil {
		return err
	}
	if result.Verdict != GroupValid {
		// Unreadable evidence is not a failed verification.
		if result.readIncomplete {
			if result.cause == nil || errors.Is(result.cause, recorder.ErrEvidenceChanged) {
				return recorder.ErrEvidenceChanged
			}
			return ErrReceiptGroupUnavailable
		}
		// A torn line can be in any member. Keep only the reason, never
		// a path or byte offset from a different recording.
		if errors.Is(result.cause, recorder.ErrTornTail) {
			return recorder.ErrTornTail
		}
		return errors.New("receipt group did not verify as complete")
	}

	// Bind this copy to the same signed manifests, even if the directory
	// changed between reading the entries and checking the group.
	name, _ := ReceiptGroupFileName(gate.GroupID, "open")
	open, hash, err := readTopologicalGroupOpen(dir, name, trusted)
	if err != nil || hash != result.OpenManifestSHA {
		return recorder.ErrEvidenceChanged
	}
	name, _ = ReceiptGroupFileName(gate.GroupID, "close")
	raw, err := readBoundedGroupFile(dir, name)
	sum := sha256.Sum256(raw)
	if err != nil || hex.EncodeToString(sum[:]) != result.CloseManifestSHA {
		return recorder.ErrEvidenceChanged
	}
	closed, err := UnmarshalReceiptGroupClose(raw, open, hash, trusted)
	if err != nil {
		return err
	}
	v, err := newGroupShardVerifier(open, hash, gate.ShardIndex)
	if err != nil {
		return err
	}
	var seq uint64
	if err := walk(func(entry recorder.Entry) error {
		if entry.SessionID != v.shard.SessionID || entry.Sequence != seq {
			return errors.New("receipt group member identity or sequence mismatch")
		}
		seq++
		return v.add(entry)
	}); err != nil {
		return err
	}
	head, err := v.head()
	if err != nil {
		return err
	}
	// VerifyReceiptGroup also verified the separate native AEL files.
	// The signed final checkpoint binds the entire local recorder chain.
	if head.CheckpointHash != closed.Shards[gate.ShardIndex].CheckpointHash {
		return errors.New("receipt group member differs from the signed close")
	}
	return nil
}

type groupAELBatchIndex interface {
	Check(ReceiptGroupOpen, bool) error
	Close() error
}

type failedGroupAELBatchIndex struct{ err error }

func (b failedGroupAELBatchIndex) Check(ReceiptGroupOpen, bool) error { return b.err }
func (b failedGroupAELBatchIndex) Close() error                       { return nil }

func verifyGroupAELWithIndex(dir string, open ReceiptGroupOpen, trusted []string, incomplete bool, index groupAELBatchIndex) error {
	if index != nil {
		return index.Check(open, incomplete)
	}
	return verifyGroupAELInventoryMode(dir, open, trusted, incomplete)
}

func verifyReceiptGroupWithIndex(dir, groupID string, trusted []string, index groupAELBatchIndex) ReceiptGroupResult {
	return verifyReceiptGroupWithContext(dir, groupID, trusted, index, nil)
}

func verifyReceiptGroupWithContext(dir, groupID string, trusted []string, index groupAELBatchIndex, ceremony *startupGroupVerification) ReceiptGroupResult {
	return verifyReceiptGroupScoped(dir, groupID, trusted, groupVerifyScope{index: index, ceremony: ceremony})
}

type groupVerifyScope struct {
	index    groupAELBatchIndex
	ceremony *startupGroupVerification
	excluded map[string]bool
	// canceled, when set, stops the work between shards without a verdict.
	canceled  func() error
	witness   bool
	recovered *evidencewitness.Head
}

func (scope groupVerifyScope) stop(result *ReceiptGroupResult) bool {
	if scope.canceled == nil {
		return false
	}
	err := scope.canceled()
	if err == nil {
		return false
	}
	result.setReadError(err)
	result.Verdict = GroupIncomplete
	result.readIncomplete = true
	return true
}

func (scope groupVerifyScope) read(dir, name string) ([]byte, error) {
	if scope.excluded[name] {
		return nil, os.ErrNotExist
	}
	return readBoundedGroupFileUsing(dir, name, scope.ceremony)
}

func (scope groupVerifyScope) head(dir string, open ReceiptGroupOpen, hash string, index int) (ReceiptGroupShardHead, error) {
	if len(scope.excluded) == 0 {
		return verifyGroupShardHeadUsing(dir, open, hash, index, scope.ceremony)
	}
	return verifyGroupShardHeadScoped(dir, open, hash, index, nil, scope.excluded)
}

func (scope groupVerifyScope) prefix(dir string, open ReceiptGroupOpen, hash string, index int) (groupPrefixHead, error) {
	if len(scope.excluded) == 0 {
		return verifyGroupShardPrefixUsing(dir, open, hash, index, scope.ceremony)
	}
	return verifyGroupShardPrefixScoped(dir, open, hash, index, nil, scope.excluded)
}

func (scope groupVerifyScope) recoveryBinding(dir string, seal RecoverySeal, trusted []string) error {
	if len(scope.excluded) == 0 {
		return verifyRecoveryBindingUsing(dir, seal, trusted, scope.ceremony)
	}
	return verifyRecoveryBindingScoped(dir, seal, trusted, false, scope.excluded)
}

func verifyReceiptGroupScoped(dir, groupID string, trusted []string, scope groupVerifyScope) (result ReceiptGroupResult) {
	index, ceremony := scope.index, scope.ceremony
	result = ReceiptGroupResult{GroupID: groupID, Verdict: GroupInvalid}
	if len(trusted) == 0 {
		result.Error = "receipt group verification requires a trusted signer key"
		return result
	}
	rootInfo, aelInfo, err := receiptGroupDirectoryIdentity(dir)
	if err != nil {
		result.setReadError(err)
		return result
	}
	before, err := fingerprintGroupDirectory(dir)
	if err != nil {
		result.setReadError(fmt.Errorf("inventory receipt group directory: %w", err))
		return result
	}
	// Recheck on every exit: a read or signature failure may have come from
	// evidence that changed after the initial inventory, not a stable corrupt input.
	defer func() {
		after, checkErr := fingerprintGroupDirectory(dir)
		endRoot, endAEL, identityErr := receiptGroupDirectoryIdentity(dir)
		if checkErr != nil || after != before || identityErr != nil || !os.SameFile(rootInfo, endRoot) || !os.SameFile(aelInfo, endAEL) {
			result.WitnessHead = evidencewitness.Head{}
			result.Verdict = GroupIncomplete
			result.readIncomplete = true
			result.cause = nil
			result.Error = "receipt group evidence changed during verification; no verdict reached; stop the writer and verify again or verify an atomic snapshot"
		}
	}()
	openName, err := ReceiptGroupFileName(groupID, "open")
	if err != nil {
		result.setReadError(err)
		return result
	}
	openBytes, err := scope.read(dir, openName)
	if err != nil {
		result.setReadError(fmt.Errorf("read receipt group opening: %w", err))
		return result
	}
	open, err := UnmarshalReceiptGroupOpen(openBytes, trusted)
	if err != nil || open.GroupID != groupID {
		result.Error = fmt.Sprintf("invalid receipt group opening: %v", err)
		return result
	}
	result.BaseSession = open.BaseSession
	openSum := sha256.Sum256(openBytes)
	result.OpenManifestSHA = hex.EncodeToString(openSum[:])
	result.ShardCount = len(open.Shards)
	if scope.witness {
		for _, shard := range open.Shards {
			result.WitnessMembers = append(result.WitnessMembers, shard.SessionID)
		}
	}
	closeName, _ := ReceiptGroupFileName(groupID, "close")
	closeBytes, err := scope.read(dir, closeName)
	if errors.Is(err, os.ErrNotExist) {
		var recovered evidencewitness.Head
		if scope.witness {
			scope.recovered = &recovered
		}
		// An incomplete predecessor remains incomplete, but any successor
		// transition already on disk must still validate its frozen heads and
		// recovery seals. Otherwise a forged or deleted seal could hide behind
		// this early verdict.
		if err := verifyGroupSessionInventoryScoped(dir, open, scope.excluded); err != nil {
			result.setReadError(err)
			return result
		}
		// A recovered incomplete group can earn witness coverage from its
		// successor's transition, so verify its own signed predecessor binding
		// and incoming transition before accepting a recovered witness head.
		if scope.witness && open.PreviousGroupID != "" {
			incoming := scope
			incoming.recovered = nil
			if err := verifyReceiptGroupTransitionScoped(dir, open, result.OpenManifestSHA, trusted, incoming); err != nil {
				result.setReadError(err)
				return result
			}
		}
		if err := verifyGroupTransitionInventoryLinksScoped(dir, result.OpenManifestSHA, "", trusted, true, scope); err != nil {
			result.setReadError(err)
			return result
		}
		if ceremony != nil {
			ceremony.prepareIncoming(open)
		}
		if err := verifyGroupAELUsing(dir, open, trusted, true, index, ceremony); err != nil && !errors.Is(err, errGroupAELOpenTail) && !errors.Is(err, errGroupAELNeighborOpenTail) {
			result.setReadError(err)
			return result
		}
		if after, err := fingerprintGroupDirectory(dir); err != nil || after != before {
			result.Error = "receipt group directory changed during verification"
			return result
		}
		endRoot, endAEL, err := receiptGroupDirectoryIdentity(dir)
		if err != nil || !os.SameFile(rootInfo, endRoot) || !os.SameFile(aelInfo, endAEL) {
			result.Error = "receipt group directory identity changed during verification"
			return result
		}
		result.Verdict = GroupIncomplete
		result.Error = "receipt group has no signed close manifest"
		result.WitnessHead = recovered
		return result
	}
	if err != nil {
		result.setReadError(fmt.Errorf("read receipt group close: %w", err))
		return result
	}
	closed, err := UnmarshalReceiptGroupClose(closeBytes, open, result.OpenManifestSHA, trusted)
	if err != nil {
		result.Error = fmt.Sprintf("invalid receipt group close: %v", err)
		return result
	}
	closeSum := sha256.Sum256(closeBytes)
	result.CloseManifestSHA = hex.EncodeToString(closeSum[:])
	for i, claimed := range closed.Shards {
		if scope.stop(&result) {
			return result
		}
		actual, err := scope.head(dir, open, result.OpenManifestSHA, i)
		if err != nil {
			result.setReadError(fmt.Errorf("receipt group shard %d: %w", i, err))
			return result
		}
		if claimed != actual {
			result.Error = fmt.Sprintf("receipt group shard %d head differs from signed close", i)
			return result
		}
	}
	// A successor is not valid merely because its own shards are closed. Its
	// signed predecessor binding and transition must also be present.
	if open.PreviousGroupID != "" {
		if err := verifyReceiptGroupTransitionScoped(dir, open, result.OpenManifestSHA, trusted, scope); err != nil {
			result.setReadError(err)
			return result
		}
	}
	if err := verifyGroupSessionInventoryScoped(dir, open, scope.excluded); err != nil {
		result.setReadError(err)
		return result
	}
	if err := verifyGroupTransitionInventoryLinksScoped(dir, result.OpenManifestSHA, result.CloseManifestSHA, trusted, true, scope); err != nil {
		result.setReadError(err)
		return result
	}
	if scope.stop(&result) {
		return result
	}
	aelErr := verifyGroupAELUsing(dir, open, trusted, false, index, ceremony)
	if aelErr != nil && !errors.Is(aelErr, errGroupAELOpenTail) && !errors.Is(aelErr, errGroupAELNeighborOpenTail) {
		result.setReadError(aelErr)
		return result
	}
	for _, item := range []struct {
		name string
		want []byte
	}{{openName, openBytes}, {closeName, closeBytes}} {
		again, err := readBoundedGroupFile(dir, item.name)
		if err != nil || string(again) != string(item.want) {
			result.Error = "receipt group manifest changed during verification"
			return result
		}
	}
	predecessorIncomplete := false
	if open.PreviousGroupID != "" {
		previousClose, _ := ReceiptGroupFileName(open.PreviousGroupID, "close")
		if _, err := os.Lstat(filepath.Join(filepath.Clean(dir), previousClose)); scope.excluded[previousClose] || errors.Is(err, os.ErrNotExist) {
			predecessorIncomplete = true
		} else if err != nil {
			result.Error = fmt.Sprintf("inspect predecessor group close: %v", err)
			return result
		}
	}
	after, err := fingerprintGroupDirectory(dir)
	if err != nil || after != before {
		result.Error = "receipt group directory changed during verification"
		return result
	}
	endRoot, endAEL, err := receiptGroupDirectoryIdentity(dir)
	if err != nil || !os.SameFile(rootInfo, endRoot) || !os.SameFile(aelInfo, endAEL) {
		result.Error = "receipt group directory identity changed during verification"
		return result
	}
	// Recorder location discovery walks beyond the group inventory's AEL paths.
	if _, err := resolveGroupLocation(dir, scope.excluded); err != nil {
		result.setReadError(err)
		return result
	}
	if errors.Is(aelErr, errGroupAELOpenTail) {
		result.Verdict = GroupIncomplete
		result.setReadError(aelErr)
		return result
	}
	if errors.Is(aelErr, errGroupAELNeighborOpenTail) {
		result.setReadError(aelErr)
	}
	if predecessorIncomplete {
		result.Error = "predecessor group is GROUP_INCOMPLETE: no signed close manifest"
	}
	result.Verdict = GroupValid
	if scope.witness {
		signer, _ := hex.DecodeString(closed.SignerKey) // Validated by UnmarshalReceiptGroupClose.
		result.WitnessHead = evidencewitness.Head{
			Format: evidencewitness.Group, Chain: groupID, Record: evidencewitness.Digest(closeBytes),
			Signer: evidencewitness.Digest(signer), State: evidencewitness.Closed,
		}
	}
	return result
}

// ReceiptGroupInventoryResult summarizes a streamed directory verification.
// It deliberately contains counts instead of retaining group IDs or reports,
// so historical directories do not require memory proportional to group
// history.
type ReceiptGroupInventoryResult struct {
	Groups     uint64
	Incomplete uint64
	Invalid    uint64
}

// VerifyReceiptGroups verifies every published group in dir and calls visit
// once per group. Unknown artifacts, orphan group gates, and a changed
// directory fail the inventory. Reports are delivered as they are verified;
// callers must not present an earlier GROUP_VALID as an overall pass if this
// function returns an error or a non-valid group count.
func VerifyReceiptGroups(dir string, trusted []string, visit func(ReceiptGroupResult) error) (ReceiptGroupInventoryResult, error) {
	if err := recorder.RefuseReceiptDirectory(dir); err != nil {
		return ReceiptGroupInventoryResult{}, err
	}
	return VerifyLegacyReceiptGroups(dir, trusted, nil, visit)
}

// VerifyLegacyReceiptGroups omits files already claimed by another evidence
// profile before dispatching legacy group decoders.
func VerifyLegacyReceiptGroups(dir string, trusted []string, excluded map[string]bool, visit func(ReceiptGroupResult) error) (summary ReceiptGroupInventoryResult, retErr error) {
	return verifyLegacyReceiptGroups(dir, trusted, groupVerifyScope{excluded: excluded}, visit)
}

// VerifyReceiptGroupWitnesses inventories groups and supplies their verified
// membership and witness heads. A recovered predecessor remains GROUP_INCOMPLETE.
func VerifyReceiptGroupWitnesses(ctx context.Context, dir string, trusted []string, excluded map[string]bool, visit func(ReceiptGroupResult) error) error {
	_, err := verifyLegacyReceiptGroups(dir, trusted, groupVerifyScope{excluded: excluded, canceled: ctx.Err, witness: true}, visit)
	return err
}

func verifyLegacyReceiptGroups(dir string, trusted []string, scope groupVerifyScope, visit func(ReceiptGroupResult) error) (summary ReceiptGroupInventoryResult, retErr error) {
	excluded := scope.excluded
	hasGroupEvidence, err := receiptGroupEvidencePresent(dir, 0, excluded)
	if err != nil {
		return summary, err
	}
	if !hasGroupEvidence {
		return summary, nil
	}
	before, err := fingerprintGroupInventory(dir, true)
	if err != nil {
		return summary, fmt.Errorf("inventory receipt groups: %w", err)
	}
	defer func() {
		after, checkErr := fingerprintGroupInventory(dir, true)
		if checkErr != nil || after != before {
			retErr = fmt.Errorf("%w: receipt group directory changed during verification", recorder.ErrEvidenceChanged)
		}
	}()
	// Validate every artifact name and reject close/transition records that
	// have no opening. Do not accumulate IDs: a second pass verifies openings.
	err = walkLegacyInventoryNames(dir, excluded, func(name string) error {
		if !strings.HasPrefix(name, "receipt-group-") {
			return nil
		}
		if err := validateGroupArtifactFileName(name); err != nil {
			return err
		}
		if strings.HasSuffix(name, "-open.json") {
			return nil
		}
		id := name[len("receipt-group-") : len("receipt-group-")+32]
		openName, _ := ReceiptGroupFileName(id, "open")
		if _, err := os.Lstat(filepath.Join(filepath.Clean(dir), openName)); excluded[openName] || errors.Is(err, os.ErrNotExist) {
			result := ReceiptGroupResult{GroupID: id, Verdict: GroupInvalid, Error: "receipt group artifact has no opening manifest"}
			if visit != nil {
				if visitErr := visit(result); visitErr != nil {
					return visitErr
				}
			}
			summary.Groups++
			summary.Invalid++
		} else if err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return summary, err
	}
	// A gated session without any matching opening is still group evidence and
	// cannot fall back to the legacy single-shard verifier.
	err = walkLegacyInventoryNames(dir, excluded, func(name string) error {
		session, start, ok := evidencename.Parse(name)
		if !ok || start != 0 {
			return nil
		}
		path := filepath.Join(filepath.Clean(dir), name)
		first, seen, firstErr := firstGroupEvidenceEntry(path)
		if firstErr != nil {
			return firstErr
		}
		if !seen {
			// Let the ordinary session verifier classify malformed or empty
			// legacy files. A gate is only recognized from a parsed first entry.
			return nil
		}
		gate, gated, gateErr := groupGateFromFirstEntry(first)
		if !gated {
			return nil
		}
		if gateErr == nil {
			openName, _ := ReceiptGroupFileName(gate.GroupID, "open")
			if excluded[openName] {
				gateErr = os.ErrNotExist
			} else {
				_, gateErr = os.Lstat(filepath.Join(filepath.Clean(dir), openName))
			}
		}
		if gateErr == nil {
			return nil
		}
		result := ReceiptGroupResult{GroupID: gate.GroupID, Verdict: GroupInvalid, Error: fmt.Sprintf("gated session %q: %v", session, gateErr)}
		if visit != nil {
			if visitErr := visit(result); visitErr != nil {
				return visitErr
			}
		}
		summary.Groups++
		summary.Invalid++
		return nil
	})
	if err != nil {
		return summary, err
	}
	index, indexErr := newGroupAELBatchIndexScoped(dir, trusted, excluded)
	if indexErr != nil {
		index = failedGroupAELBatchIndex{err: indexErr}
	}
	defer func() { retErr = errors.Join(retErr, index.Close()) }()
	scope.index = index
	err = walkLegacyInventoryNames(dir, excluded, func(name string) error {
		if !strings.HasPrefix(name, "receipt-group-") || !strings.HasSuffix(name, "-open.json") {
			return nil
		}
		id := name[len("receipt-group-") : len("receipt-group-")+32]
		result := verifyReceiptGroupScoped(dir, id, trusted, scope)
		if visit != nil {
			if visitErr := visit(result); visitErr != nil {
				return visitErr
			}
		}
		summary.Groups++
		switch result.Verdict {
		case GroupValid:
		case GroupIncomplete:
			summary.Incomplete++
		default:
			summary.Invalid++
		}
		return nil
	})
	if err != nil {
		return summary, err
	}
	return summary, nil
}

func receiptGroupDirectoryIdentity(dir string) (os.FileInfo, os.FileInfo, error) {
	root, err := os.Lstat(filepath.Clean(dir))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, fmt.Errorf("receipt group evidence path is not a real directory: %w", err)
		}
		return nil, nil, fmt.Errorf("inspect receipt group evidence path: %w", err)
	}
	if !root.IsDir() || root.Mode()&os.ModeSymlink != 0 {
		return nil, nil, errors.New("receipt group evidence path is not a real directory")
	}
	ael, err := os.Lstat(filepath.Join(filepath.Clean(dir), "ael"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, fmt.Errorf("receipt group AEL path is not a real directory: %w", err)
		}
		return nil, nil, fmt.Errorf("inspect receipt group AEL path: %w", err)
	}
	if !ael.IsDir() || ael.Mode()&os.ModeSymlink != 0 {
		return nil, nil, errors.New("receipt group AEL path is not a real directory")
	}
	return root, ael, nil
}

func missingGroupTransitionError(groupID string, err error) error {
	return fmt.Errorf("receipt group transition missing for %s; stop the recorder and run pipelock evidence repair-group-transition --dir <evidence-dir> --group %s --key-file <opening-key>: %w", groupID, groupID, err)
}

func verifyReceiptGroupTransitionWithContext(dir string, successor ReceiptGroupOpen, newHash string, trusted []string, ceremony *startupGroupVerification) error {
	return verifyReceiptGroupTransitionScoped(dir, successor, newHash, trusted, groupVerifyScope{ceremony: ceremony})
}

func verifyReceiptGroupTransitionScoped(dir string, successor ReceiptGroupOpen, newHash string, trusted []string, scope groupVerifyScope) (retErr error) {
	ceremony := scope.ceremony
	if ceremony != nil {
		if err := ceremony.check(); err != nil {
			return err
		}
		if ceremony.transitions[newHash] {
			return nil
		}
		defer func() {
			if retErr == nil {
				ceremony.transitions[newHash] = true
			}
		}()
	}
	oldName, _ := ReceiptGroupFileName(successor.PreviousGroupID, "open")
	oldBytes, err := scope.read(dir, oldName)
	if err != nil {
		return fmt.Errorf("receipt group predecessor opening missing: %w", err)
	}
	oldSum := sha256.Sum256(oldBytes)
	oldHash := hex.EncodeToString(oldSum[:])
	if oldHash != successor.PreviousOpenManifestSHA256 {
		return errors.New("receipt group predecessor opening digest differs")
	}
	predecessor, err := UnmarshalReceiptGroupOpen(oldBytes, trusted)
	if err != nil || predecessor.GroupID != successor.PreviousGroupID {
		return errors.New("receipt group predecessor opening invalid")
	}
	oldCloseName, _ := ReceiptGroupFileName(predecessor.GroupID, "close")
	oldCloseHash := ""
	var predecessorClose ReceiptGroupClose
	if oldCloseBytes, err := scope.read(dir, oldCloseName); err == nil {
		predecessorClose, err = UnmarshalReceiptGroupClose(oldCloseBytes, predecessor, oldHash, trusted)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(oldCloseBytes)
		oldCloseHash = hex.EncodeToString(digest[:])
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	transitionName, _ := ReceiptGroupFileName(successor.GroupID, "transition")
	transitionBytes, err := scope.read(dir, transitionName)
	if errors.Is(err, os.ErrNotExist) {
		return missingGroupTransitionError(successor.GroupID, err)
	}
	if err != nil {
		return fmt.Errorf("read receipt group transition: %w", err)
	}
	transition, err := UnmarshalReceiptGroupTransition(transitionBytes, successor, predecessor, newHash, oldHash, oldCloseHash, trusted)
	if err != nil {
		return err
	}
	if err := verifyGroupTransitionInventoryLinksScoped(dir, oldHash, oldCloseHash, trusted, false, scope); err != nil {
		return err
	}
	for i, claim := range transition.Predecessors {
		if scope.canceled != nil {
			if err := scope.canceled(); err != nil {
				return err
			}
		}
		if oldCloseHash != "" {
			signed := predecessorClose.Shards[i]
			if claim.ShardIndex != signed.ShardIndex || claim.SessionID != signed.SessionID || claim.FinalChainSeq != signed.FinalChainSeq || claim.FinalChainHash != signed.FinalChainHash {
				return fmt.Errorf("receipt group predecessor shard %d differs from signed close", i)
			}
			head, err := scope.head(dir, predecessor, oldHash, i)
			if err != nil || claim.ShardIndex != i || claim.SessionID != head.SessionID || claim.FinalChainSeq != head.FinalChainSeq || claim.FinalChainHash != head.FinalChainHash || claim.RecoverySealSHA256 != "" {
				return fmt.Errorf("receipt group predecessor shard %d differs from transition", i)
			}
			continue
		}
		head, err := scope.prefix(dir, predecessor, oldHash, i)
		if err != nil {
			return fmt.Errorf("verify receipt group incomplete predecessor shard %d: %w", i, err)
		}
		if claim.ShardIndex != i || claim.SessionID != predecessor.Shards[i].SessionID || claim.FinalChainSeq != head.seq || claim.FinalChainHash != head.hash {
			return fmt.Errorf("receipt group incomplete predecessor shard %d differs from transition", i)
		}
		if !head.torn {
			if claim.RecoverySealSHA256 != "" {
				return fmt.Errorf("receipt group predecessor shard %d claims an unnecessary recovery seal", i)
			}
			continue
		}
		if claim.RecoverySealSHA256 == "" {
			return fmt.Errorf("receipt group predecessor shard %d lacks a recovery seal", i)
		}
		sealBytes, err := readClaimBytes(filepath.Join(filepath.Clean(dir), ChainLinkFileName(claim.SessionID)))
		if err != nil {
			return fmt.Errorf("receipt group predecessor shard %d recovery seal missing: %w", i, err)
		}
		digest := sha256.Sum256(sealBytes)
		if hex.EncodeToString(digest[:]) != claim.RecoverySealSHA256 {
			return fmt.Errorf("receipt group predecessor shard %d recovery seal digest differs", i)
		}
		seal, err := UnmarshalRecoverySeal(sealBytes)
		if err != nil {
			return fmt.Errorf("decode receipt group predecessor shard %d recovery seal: %w", i, err)
		}
		if seal.PredecessorSession != claim.SessionID || seal.SuccessorSession != successor.Shards[i%len(successor.Shards)].SessionID {
			return fmt.Errorf("receipt group predecessor shard %d recovery seal binding differs", i)
		}
		if err := scope.recoveryBinding(dir, seal, trusted); err != nil {
			return fmt.Errorf("receipt group predecessor shard %d recovery seal invalid: %w", i, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(filepath.Clean(dir), transitionName)); err != nil {
		return errors.New("receipt group transition changed during verification")
	}
	if scope.recovered != nil && oldCloseHash == "" {
		signer, _ := hex.DecodeString(transition.SignerKey) // Validated by UnmarshalReceiptGroupTransition.
		*scope.recovered = evidencewitness.Head{
			Format: evidencewitness.Group, Chain: predecessor.GroupID, Record: evidencewitness.Digest(transitionBytes),
			Signer: evidencewitness.Digest(signer), State: evidencewitness.Unsealed,
		}
	}
	return nil
}
