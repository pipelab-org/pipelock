// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestReassemblyConcurrentSharedViews(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	defer sc.Close()
	body := strings.Repeat("a!", maxReassembledTokenLen+104) + reassemblyBang(hex.EncodeToString([]byte(inspectionLimitAWSKey())))
	control := MustNew(cfg)
	control.reassemblyPlan = nil
	absent := control.ScanTextForDLP(t.Context(), body)
	control.Close()
	if slices.Contains(matchNames(absent.Matches), "AWS Access ID") {
		t.Fatal("control does not isolate terminal coverage")
	}
	ctx, release := WithSharedDecodes(t.Context())
	defer release()
	const workers = 4
	failures := make(chan error, workers)
	var group sync.WaitGroup
	for range workers {
		group.Go(func() {
			for range 2 {
				result := sc.ScanTextForDLP(ctx, body)
				if result.Clean || HasInspectionLimit(result.Matches) || !slices.Contains(matchNames(result.Matches), "AWS Access ID") {
					failures <- fmt.Errorf("shared scan lost independent terminal state: %+v", result)
					return
				}
			}
		})
	}
	group.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
}

func TestReassemblyConcurrentReceiptViews(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name: "Receipt fixture", Regex: `RECEIPT-CHECK-[0-9]{6}`, Severity: config.SeverityHigh,
	})
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	clean := base64.StdEncoding.EncodeToString([]byte("ordinary receipt text"))
	matched := base64.StdEncoding.EncodeToString([]byte("RECEIPT-CHECK-" + "123456"))
	texts := []string{clean, matched, clean + " | " + matched}
	reference := make([]TextDLPResult, len(texts))
	for i, value := range texts {
		reference[i] = sc.ScanTextForReceiptDLP(t.Context(), value)
	}
	if !reference[0].Clean || reference[1].Clean {
		t.Fatal("fixture needs both a clean view and a detected value")
	}
	ctx, release := WithSharedDecodes(t.Context())
	defer release()
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			for i, value := range texts {
				got := sc.ScanTextForReceiptDLP(ctx, value)
				if !reflect.DeepEqual(got, reference[i]) {
					t.Errorf("shared receipt view %d: got %+v, want %+v", i, got, reference[i])
				}
			}
		})
	}
	group.Wait()
}
