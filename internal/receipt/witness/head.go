// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/luckyPipewrench/pipelock/internal/evidencename"
	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

// Coverage describes one presented chain or receipt group. Sequence ranges
// start at zero. For a group, position zero denotes its signed manifest.
// The end position can be unknown if the receipts could not be inspected.
type Coverage struct {
	Location         string  `json:"location,omitempty"`
	Format           string  `json:"format"`
	Chain            string  `json:"chain"`
	Members          int     `json:"members,omitempty"`
	Through          *uint64 `json:"witnessed_through,omitempty"`
	PresentedThrough *uint64 `json:"presented_through,omitempty"`
	State            string  `json:"witness_state,omitempty"`
	TornTail         bool    `json:"torn_tail,omitempty"`
	Error            string  `json:"error,omitempty"`
}

func loadPins(paths []string) ([]*pqsig.PublicKey, error) {
	if len(paths) == 0 {
		return nil, errors.New("expected at least one independently pinned ML-DSA-87 witness key")
	}
	pins := make([]*pqsig.PublicKey, 0, len(paths))
	for _, path := range paths {
		pin, err := loadPublicKey(path)
		if err != nil {
			return nil, err
		}
		pins = append(pins, pin)
	}
	return pins, nil
}

func headPacket(data []byte) bool {
	var envelope struct {
		Kind string `json:"kind"`
	}
	return json.Unmarshal(data, &envelope) == nil && envelope.Kind == evidencewitness.PacketKind
}

func verifyHead(ctx context.Context, paths []string, receipt ed25519.PublicKey, pins []*pqsig.PublicKey, data []byte) Report {
	report := Report{Receipt: "not_verified", Witness: "not_checked"}
	head, err := evidencewitness.Verify(data, pins)
	if err != nil {
		if errors.Is(err, evidencewitness.ErrUnsupported) {
			return report.fail(unsupported, "failed", err)
		}
		return report.fail(invalid, "failed", err)
	}
	coverage := Coverage{Format: head.Format, Chain: head.Chain}
	if head.Format == evidencewitness.Group {
		return report.fail(inputError, report.Witness, errors.New("receipt group head witnesses require --directory"))
	}
	keys := []ed25519.PublicKey{receipt}
	if head.Format == evidencewitness.V3 {
		dir := len(paths) == 1 && isDirectory(paths[0])
		return verifyV3Position(ctx, paths, head, v3.Options{Directory: dir, DiskIndex: true, Keys: keys})
	} else {
		if len(paths) != 1 || !isDirectory(paths[0]) {
			return report.fail(inputError, report.Witness, errors.New("legacy head witness requires one evidence directory"))
		}
		location, err := recorder.ResolveEvidenceLocation(paths[0], "", recorder.MixedReceiptProfiles)
		if err != nil {
			return report.fail(inputError, report.Witness, err)
		}
		coverage.PresentedThrough, coverage.TornTail, err = verifyLegacyHead(ctx, location, head.Chain, &head, keys)
		if err != nil {
			return report.fail(invalid, "failed", err)
		}
		report.Receipt = "verified_checkpoint_prefix"
	}
	coverage.Through, coverage.State = &head.Sequence, head.State
	report.Coverage = []Coverage{coverage}
	report.Witness = "verified"
	return report
}

func verifyV3Position(ctx context.Context, paths []string, head evidencewitness.Head, opts v3.Options) Report {
	report := Report{Receipt: "not_verified", Witness: "not_checked"}
	result, match, err := v3.VerifyWitnessHeads(ctx, paths, opts, map[string]evidencewitness.Head{head.Chain: head})
	if err != nil {
		return report.fail(inputError, report.Witness, err)
	}
	report.Receipt = result.Verdict
	if why, verified := match[head.Chain]; !verified || why != "" {
		if result.Verdict == "UNSUPPORTED" || result.Verdict == "INCOMPLETE" {
			return report.fail(unsupported, "unsupported", fmt.Errorf("receipt verification returned %s", result.Verdict))
		}
		return report.fail(invalid, "failed", fmt.Errorf("cannot match v3 witness: %s %s", report.Receipt, why))
	}
	coverage := Coverage{Format: head.Format, Chain: head.Chain, Through: &head.Sequence, State: head.State}
	for _, history := range result.Histories {
		for _, stream := range history.Streams {
			if stream.Stream == head.Chain {
				coverage.PresentedThrough = v3PresentedThrough(stream.Tip)
			}
		}
	}
	report.Coverage = []Coverage{coverage}
	report.Witness = "verified"
	return report
}

func isDirectory(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// verifyLegacyHead uses the recorder's canonical chain and checkpoint
// verifiers. A checkpoint witness covers the checkpoint itself and the
// hash-linked legacy records that precede it. It requires one strict genesis
// through the witness and a pinned Ed25519 signature on that checkpoint.
func verifyLegacyHead(ctx context.Context, location recorder.EvidenceLocation, session string, head *evidencewitness.Head, keys []ed25519.PublicKey) (*uint64, bool, error) {
	var walker recorder.ChainWalker
	var next uint64
	var last *uint64
	matched := false
	err := recorder.WalkSessionHistoryResolved(location, session, func(entry recorder.Entry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.Sequence != next || entry.SessionID != session || entry.Type == recorder.GroupGateEntryType ||
			recorder.EntryVersionHasNamespace(entry.Version) {
			return errors.New("legacy witness requires one consecutive standalone chain from genesis")
		}
		if err := walker.Add(entry); err != nil {
			return err
		}
		last = &entry.Sequence
		next++
		if head == nil || entry.Sequence != head.Sequence {
			return nil
		}
		if entry.Type != "checkpoint" || "sha256:"+entry.Hash != head.Record {
			return errors.New("legacy receipt does not match the witnessed checkpoint")
		}
		for _, key := range keys {
			if evidencewitness.Digest(key) == head.Signer && recorder.VerifyCheckpoints([]recorder.Entry{entry}, key) == nil {
				matched = true
				return nil
			}
		}
		return errors.New("witnessed legacy checkpoint has no matching pinned Ed25519 signature")
	})
	// Complete entries before a torn tail may still carry a valid checkpoint.
	// The witness covers only that prefix and never authenticates torn bytes.
	torn := errors.Is(err, recorder.ErrTornTail)
	if matched && torn {
		err = nil
	}
	if err == nil && head != nil && !matched {
		err = errors.New("legacy receipt history ends before the witnessed checkpoint")
	}
	return last, torn, err
}

// VerifyDirectory requires an automatic witness per presented chain or group. Directory
// verification reports valid partial coverage and separately lists missing or
// invalid witnesses. It uses exclusively the caller's two sets of pins.
func VerifyDirectory(ctx context.Context, dir string, keys []ed25519.PublicKey, publicPaths []string) Report {
	report := Report{Receipt: "not_verified", Witness: "not_checked"}
	if len(keys) == 0 {
		return report.fail(inputError, report.Witness, errors.New("expected independently pinned Ed25519 receipt keys"))
	}
	pins, err := loadPins(publicPaths)
	if err != nil {
		return report.fail(inputError, report.Witness, err)
	}
	locations, err := recorder.DiscoverWitnessLocations(dir)
	if err != nil {
		return report.fail(inputError, report.Witness, err)
	}
	for _, location := range locations {
		items, err := verifyLocation(ctx, location, keys, pins)
		if err != nil {
			return report.fail(inputError, "failed", err)
		}
		report.Coverage = append(report.Coverage, items...)
	}
	if len(report.Coverage) == 0 {
		return report.fail(invalid, "failed", errors.New("no witnessable receipt histories in directory"))
	}
	for _, item := range report.Coverage {
		if item.Error != "" || item.Through == nil {
			return report.fail(invalid, "failed", errors.New("one or more receipt histories lack a valid witness"))
		}
	}
	report.Receipt, report.Witness = "presented_ranges", "verified"
	return report
}

func verifyLocation(ctx context.Context, location recorder.EvidenceLocation, keys []ed25519.PublicKey, pins []*pqsig.PublicKey) ([]Coverage, error) {
	entries, err := recorder.ReadEvidenceLocationEntries(location)
	if err != nil {
		return nil, err
	}
	sessions := make(map[string]bool)
	packets := make(map[string]evidencewitness.Head)
	packetErrors := make(map[string]string)
	v3Files := make(map[string]bool)
	hasGroup := false
	var items []Coverage
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case evidencename.ClaimsReceiptName(name):
			v3Files[name] = true
		case evidencename.IsReceiptGroupArtifact(name):
			hasGroup = true
		case evidencename.IsReceiptHeadWitness(name):
			data, err := readSmall(filepath.Join(location.Dir, name))
			var head evidencewitness.Head
			if err == nil {
				head, err = evidencewitness.Verify(data, pins)
			}
			if err != nil {
				packetErrors[name] = err.Error()
			} else if head.Filename() != name {
				packetErrors[name] = "witness filename identifies a different chain"
			} else {
				packets[name] = head
			}
		default:
			if session, _, ok := evidencename.Parse(name); ok {
				sessions[session] = true
			}
		}
	}
	if hasGroup {
		groupItems, err := verifyGroups(ctx, location, keys, v3Files, sessions, groupPackets{heads: packets, failures: packetErrors})
		if err != nil {
			return nil, err
		}
		items = append(items, groupItems...)
	}
	for _, session := range slices.Sorted(maps.Keys(sessions)) {
		item, head := describeCoverage(location.ID, evidencewitness.Legacy, session, packets, packetErrors)
		last, torn, err := verifyLegacyHead(ctx, location, session, head, keys)
		item.PresentedThrough, item.TornTail = last, torn
		applyCoverage(&item, head, err)
		items = append(items, item)
	}
	if len(v3Files) > 0 {
		v3Items, err := verifyV3Location(ctx, location, keys, packets, packetErrors)
		if err != nil {
			return nil, err
		}
		items = append(items, v3Items...)
	}
	for _, item := range items {
		name := evidencewitness.Filename(item.Format, item.Chain)
		delete(packets, name)
		delete(packetErrors, name)
	}
	for _, name := range slices.Sorted(maps.Keys(packets)) {
		head := packets[name]
		items = append(items, Coverage{Location: location.ID, Format: head.Format, Chain: head.Chain, Error: "witness has no matching receipt chain"})
	}
	for _, name := range slices.Sorted(maps.Keys(packetErrors)) {
		items = append(items, Coverage{Location: location.ID, Chain: name, Error: packetErrors[name]})
	}
	return items, nil
}

type groupPackets struct {
	heads    map[string]evidencewitness.Head
	failures map[string]string
}

func verifyGroups(ctx context.Context, location recorder.EvidenceLocation, keys []ed25519.PublicKey, v3Files, sessions map[string]bool, packets groupPackets) ([]Coverage, error) {
	trusted := make([]string, 0, len(keys))
	for _, key := range keys {
		trusted = append(trusted, hex.EncodeToString(key))
	}
	var items []Coverage
	err := receipt.VerifyReceiptGroupWitnesses(ctx, location.Dir, trusted, v3Files, func(result receipt.ReceiptGroupResult) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, session := range result.WitnessMembers {
			delete(sessions, session)
		}
		item, head := describeCoverage(location.ID, evidencewitness.Group, result.GroupID, packets.heads, packets.failures)
		item.Members = result.ShardCount
		switch {
		case result.WitnessHead.Format == "":
			item.Error = fmt.Sprintf("%s: %s", result.Verdict, result.Error)
		case head != nil:
			item.PresentedThrough = &result.WitnessHead.Sequence
			if *head != result.WitnessHead {
				item.Error = "receipt group does not match the witnessed manifest"
			}
		}
		applyCoverage(&item, head, nil)
		items = append(items, item)
		return nil
	})
	return items, err
}

func describeCoverage(location, format, chain string, packets map[string]evidencewitness.Head, packetErrors map[string]string) (Coverage, *evidencewitness.Head) {
	item := Coverage{Location: location, Format: format, Chain: chain}
	name := evidencewitness.Filename(format, chain)
	if head, found := packets[name]; found {
		return item, &head
	}
	item.Error = packetErrors[name]
	if item.Error == "" {
		item.Error = "required witness is missing"
	}
	return item, nil
}

func verifyV3Location(ctx context.Context, location recorder.EvidenceLocation, keys []ed25519.PublicKey, packets map[string]evidencewitness.Head, packetErrors map[string]string) ([]Coverage, error) {
	heads := make(map[string]evidencewitness.Head)
	for _, head := range packets {
		if head.Format == evidencewitness.V3 {
			heads[head.Chain] = head
		}
	}
	result, matches, err := v3.VerifyWitnessHeads(ctx, []string{location.Dir}, v3.Options{Directory: true, DiskIndex: true, Keys: keys}, heads)
	if err != nil {
		return nil, err
	}
	var items []Coverage
	for _, history := range result.Histories {
		for _, stream := range history.Streams {
			item, head := describeCoverage(location.ID, evidencewitness.V3, stream.Stream, packets, packetErrors)
			item.PresentedThrough = v3PresentedThrough(stream.Tip)
			why, checked := matches[stream.Stream]
			if !checked {
				why = result.Verdict
			}
			if why != "" && head != nil {
				item.Error = why
			}
			applyCoverage(&item, head, nil)
			items = append(items, item)
		}
	}
	if len(items) == 0 {
		items = append(items, Coverage{Location: location.ID, Format: evidencewitness.V3, Error: result.Verdict})
	}
	return items, nil
}

func applyCoverage(item *Coverage, head *evidencewitness.Head, err error) {
	if err != nil {
		item.Error = err.Error()
	}
	if item.Error == "" && head != nil {
		item.Through, item.State = &head.Sequence, head.State
	}
}

func v3PresentedThrough(tip *v3.Position) *uint64 {
	if tip == nil {
		return nil
	}
	seq := tip.Seq
	if seq < 0 {
		return nil
	}
	through := uint64(seq)
	return &through
}
