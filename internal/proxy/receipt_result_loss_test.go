// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"errors"
	"net/http"
	"os"
	"syscall"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
)

// The HTTP paths buffer a required outcome instead of syncing it. A storage
// refusal still loses the result of a request that was already sent.
func TestRefusedBufferedOutcomeMarksLoss(t *testing.T) {
	type emitter struct {
		intent  func(receipt.EmitOpts) error
		outcome func(receipt.EmitOpts)
	}
	for _, tc := range []struct {
		name string
		make func(*Proxy, *config.Config) emitter
	}{
		{"proxy", func(p *Proxy, cfg *config.Config) emitter {
			return emitter{p.emitRequiredReceipt, func(o receipt.EmitOpts) { p.emitOutcomeReceipt(cfg, o, "200", 2, "complete") }}
		}},
		{"reverse", func(p *Proxy, cfg *config.Config) emitter {
			rp := &ReverseProxyHandler{owner: p, cfgPtr: &p.cfgPtr, receiptEmitterPtr: &p.receiptEmitterPtr, v2EmitterPtr: &p.v2EmitterPtr, logger: p.logger, metrics: p.metrics}
			return emitter{rp.emitRequiredReceipt, func(o receipt.EmitOpts) { rp.emitOutcomeReceipt(cfg, o, "200", 2, "complete") }}
		}},
		{"intercept", func(p *Proxy, cfg *config.Config) emitter {
			ic := &InterceptContext{Proxy: p, Config: cfg, Logger: p.logger, Metrics: p.metrics}
			return emitter{
				func(o receipt.EmitOpts) error { return interceptEmitRequiredReceipt(ic, o) },
				func(o receipt.EmitOpts) {
					interceptEmitOutcomeReceipt(ic, o, config.ActionAllow, http.StatusOK, 2, "complete")
				},
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, e, _ := newNativeCapacityProxy(t, nativeRequestRecords+4)
			allow := func(*os.File, int64, int64) error { return nil }
			p.recorder.SetReserveForTest(allow)
			e.SetNativeReserveForTest(allow)
			emit := tc.make(p, p.CurrentConfig())
			opts := func() receipt.EmitOpts {
				return receipt.EmitOpts{
					ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: "forward",
					Method: http.MethodGet, Target: "https://api.vendor.example/data",
				}
			}

			// This caller has no native lease. Another admission holds one.
			sent := opts()
			if err := emit.intent(sent); err != nil {
				t.Fatal(err)
			}
			pending, err := e.AdmitNative(opts(), 4)
			if err != nil {
				t.Fatal(err)
			}
			defer pending.ReleaseNativeAdmission()
			if err := p.emitRequiredReceipt(pending); err != nil {
				t.Fatal(err)
			}

			e.SetNativeReserveForTest(func(*os.File, int64, int64) error { return syscall.ENOSPC })
			emit.outcome(sent)
			if err := e.HealthError(); !errors.Is(err, syscall.ENOSPC) {
				t.Fatalf("lost required outcome left writer health = %v", err)
			}
		})
	}
}
