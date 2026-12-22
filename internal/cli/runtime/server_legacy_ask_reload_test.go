// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestServerReload_LegacyAskTransitionsAcrossModes(t *testing.T) {
	writeCfg := func(t *testing.T, dir, mode, respAction, baseAction string) string {
		t.Helper()
		profileDir := filepath.ToSlash(filepath.Join(dir, "profiles"))
		if err := os.MkdirAll(profileDir, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, fmt.Sprintf("%s-%s-%s.yaml", mode, respAction, baseAction))
		body := fmt.Sprintf(
			"version: 1\nmode: %s\napi_allowlist: [\"api.example.com\"]\nflight_recorder: {enabled: false}\nsession_profiling: {enabled: true}\nresponse_scanning:\n  enabled: true\n  action: %s\nbehavioral_baseline:\n  enabled: true\n  profile_dir: %q\n  deviation_action: %s\n",
			mode, respAction, profileDir, baseAction,
		)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	transitions := []struct {
		name              string
		fromResp          string
		fromBase          string
		toResp            string
		toBase            string
		wantRejectAll     bool
		wantRejectStrict  bool
		wantDowngradeWarn bool
	}{
		{
			name:     "baseline_block_to_ask",
			fromResp: config.ActionBlock, fromBase: config.ActionBlock,
			toResp: config.ActionBlock, toBase: config.ActionAsk,
		},
		{
			name:     "response_block_to_ask",
			fromResp: config.ActionBlock, fromBase: config.ActionBlock,
			toResp: config.ActionAsk, toBase: config.ActionBlock,
		},
		{
			name:     "both_ask_to_ask",
			fromResp: config.ActionAsk, fromBase: config.ActionAsk,
			toResp: config.ActionAsk, toBase: config.ActionAsk,
		},
		{
			name:     "both_ask_to_block",
			fromResp: config.ActionAsk, fromBase: config.ActionAsk,
			toResp: config.ActionBlock, toBase: config.ActionBlock,
		},
		{
			name:     "baseline_ask_to_warn_rejected",
			fromResp: config.ActionBlock, fromBase: config.ActionAsk,
			toResp: config.ActionBlock, toBase: config.ActionWarn,
			wantRejectAll: true,
		},
		{
			name:     "response_ask_to_warn_downgraded",
			fromResp: config.ActionAsk, fromBase: config.ActionBlock,
			toResp: config.ActionWarn, toBase: config.ActionBlock,
			wantRejectStrict:  true,
			wantDowngradeWarn: true,
		},
		{
			name:     "response_ask_to_strip_downgraded",
			fromResp: config.ActionAsk, fromBase: config.ActionBlock,
			toResp: config.ActionStrip, toBase: config.ActionBlock,
			wantRejectStrict:  true,
			wantDowngradeWarn: true,
		},
	}

	for _, mode := range []string{config.ModeBalanced, config.ModeStrict, config.ModeAudit} {
		for _, tc := range transitions {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				initialPath := writeCfg(t, dir, mode, tc.fromResp, tc.fromBase)
				s, output := newTestServer(t, func(o *ServerOpts) { o.ConfigFile = initialPath })

				nextPath := writeCfg(t, dir, mode, tc.toResp, tc.toBase)
				nextCfg, err := config.Load(nextPath)
				if err != nil {
					t.Fatalf("config.Load(%s): %v", nextPath, err)
				}

				before := len(output.String())
				s.lastReloadAt = time.Time{}
				reloadErr := s.Reload(nextCfg)
				reloadLog := output.String()[before:]

				wantReject := tc.wantRejectAll || (tc.wantRejectStrict && mode == config.ModeStrict)
				if wantReject {
					if reloadErr == nil {
						t.Fatalf("expected reload rejection, got nil (log=%s)", reloadLog)
					}
					return
				}
				if reloadErr != nil {
					t.Fatalf("unexpected reload error: %v (log=%s)", reloadErr, reloadLog)
				}
				gotDowngrade := strings.Contains(reloadLog, "action downgraded")
				if gotDowngrade != tc.wantDowngradeWarn {
					t.Fatalf("downgrade warning present = %t, want %t; log:\n%s", gotDowngrade, tc.wantDowngradeWarn, reloadLog)
				}
			})
		}
	}
}
