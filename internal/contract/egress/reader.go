// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/contract/receipt"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
)

// ReadScope comes from the trusted session checkpoint and effective policy,
// never from the receipts being queried. LastHash commits to a single dedicated
// chain from genesis. The caller authenticates the checkpoint's run and session
// binding. Empty optional envelope fields must also match exactly.
type ReadScope struct {
	Registry           *egressevidence.Registry
	PublicKey          ed25519.PublicKey
	LastHash           string
	PolicyHash         string
	Principal          string
	Actor              string
	DelegationChain    []string
	ActiveManifestHash string
	ContractHash       string
	SelectorID         string
	ContractGeneration uint64
}

// DecisionSummary reports only signed observations. PairedAll means every
// observed decision had a corresponding intent and a known outcome. It says
// nothing about unobserved decisions, durable confirmation or site coverage.
// Contradictions count observed releases inconsistent with the planned form.
type DecisionSummary struct {
	Decisions      int  `json:"decisions"`
	Paired         int  `json:"paired"`
	Incomplete     int  `json:"incomplete"`
	Contradictions int  `json:"contradictions"`
	PairedAll      bool `json:"paired_all"`
}

func (s ReadScope) matches(r receipt.EvidenceReceipt) bool {
	return r.PolicyHash == s.PolicyHash && r.Principal == s.Principal && r.Actor == s.Actor &&
		slices.Equal(r.DelegationChain, s.DelegationChain) && r.ActiveManifestHash == s.ActiveManifestHash &&
		r.ContractHash == s.ContractHash && r.SelectorID == s.SelectorID && r.ContractGeneration == s.ContractGeneration
}

// ReadDecisions consumes original v2 receipt bytes in append order. Exact
// retries are idempotent. A malformed or unauthenticated chain yields no
// trusted result. A verified chain with missing phases retains its counts.
func ReadDecisions(scope ReadScope, records [][]byte) (DecisionSummary, error) {
	return readDecisions(scope, records, nil)
}

// ReadDecisionRecords verifies like ReadDecisions and also returns the latest
// signed record of each decision, in the order the decisions first appeared.
// A decision whose outcome was never recorded is returned as its intent.
func ReadDecisionRecords(scope ReadScope, records [][]byte) ([]egressevidence.Decision, DecisionSummary, error) {
	var out []egressevidence.Decision
	index := make(map[string]int)
	summary, err := readDecisions(scope, records, func(d egressevidence.Decision) {
		if i, ok := index[d.DecisionID]; ok {
			out[i] = d
			return
		}
		index[d.DecisionID] = len(out)
		out = append(out, d)
	})
	if err != nil {
		return nil, DecisionSummary{}, err
	}
	return out, summary, nil
}

func readDecisions(scope ReadScope, records [][]byte, visit func(egressevidence.Decision)) (DecisionSummary, error) {
	scope.PolicyHash = receipt.NormalizePolicyHash(scope.PolicyHash)
	if len(scope.PublicKey) != ed25519.PublicKeySize || scope.LastHash == "" || receipt.ValidatePolicyHash(scope.PolicyHash) != nil ||
		strings.TrimSpace(scope.Principal) == "" || strings.TrimSpace(scope.Actor) == "" {
		return DecisionSummary{}, errors.New("missing egress verification context")
	}
	digest, err := RegistryHash(scope.Registry)
	if err != nil {
		return DecisionSummary{}, errors.New("missing egress registry")
	}
	chain := receipt.NewChainWalker(receipt.ChainVerifyOptions{
		PinnedKey: scope.PublicKey, ExpectPayloadKind: receipt.PayloadSecretEgressDecisionV1, ExpectHeadHash: scope.LastHash,
	})
	events := make(map[string]int)
	decisions := make(map[string]*egressevidence.Decision)
	var summary DecisionSummary
	for i, raw := range records {
		r, parseErr := receipt.ParseEvidenceReceipt(raw)
		if parseErr != nil {
			return DecisionSummary{}, errors.New("invalid egress receipt")
		}
		if j, ok := events[r.EventID]; ok {
			if !bytes.Equal(records[j], raw) {
				return DecisionSummary{}, errors.New("conflicting egress event")
			}
			continue
		}
		if !scope.matches(r) || !chain.Add(r) {
			return DecisionSummary{}, errors.New("egress chain or context mismatch")
		}
		events[r.EventID] = i
		var p receipt.PayloadSecretEgressDecisionV1Struct
		if json.Unmarshal(r.Payload, &p) != nil || p.RegistryHash != digest || p.Decision.ValidateAt(scope.Registry) != nil {
			return DecisionSummary{}, errors.New("egress registry binding mismatch")
		}
		if !summary.add(decisions, p.Decision) {
			return DecisionSummary{}, errors.New("conflicting egress decision")
		}
		if visit != nil {
			visit(p.Decision)
		}
	}
	result := chain.Result()
	if !result.Valid || !result.SignaturesVerified || !result.HeadVerified {
		return DecisionSummary{}, errors.New("unverified egress chain")
	}
	summary.PairedAll = summary.Decisions > 0 && summary.Incomplete == 0
	return summary, nil
}

// A nil entry records an outcome already seen, including an orphan. An
// outcome can never be repaired by an intent appended after the fact.
func (s *DecisionSummary) add(decisions map[string]*egressevidence.Decision, d egressevidence.Decision) bool {
	if o := d.Outcome; o != nil && (o.Release == egressevidence.ReleaseComplete || o.Release == egressevidence.ReleasePartial) {
		// A positive release contradicts a plan to send nothing even if
		// the observed form is unknown or the original intent is missing.
		if d.PlannedByteForm == egressevidence.ByteFormNone || (o.ByteForm != egressevidence.ByteFormUnknown && o.ByteForm != d.PlannedByteForm) {
			s.Contradictions++
		}
	}
	intent, seen := decisions[d.DecisionID]
	if !seen {
		s.Decisions++
		s.Incomplete++
		decisions[d.DecisionID] = nil
		if d.Phase == egressevidence.PhaseIntent {
			decisions[d.DecisionID] = &d
		}
		return true
	}
	if intent == nil || d.ValidateOutcomeOf(*intent) != nil {
		return false
	}
	decisions[d.DecisionID] = nil
	s.Paired++
	outcome := d.Outcome
	if outcome.Release == egressevidence.ReleaseUnknown || outcome.ByteForm == egressevidence.ByteFormUnknown {
		return true
	}
	s.Incomplete--
	return true
}
