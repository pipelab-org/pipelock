// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

// The command printed in a refused MCP result must work as printed, and the
// same ID must export the signed receipt for that refusal.
func TestBlockedMCPResponseReferenceExportsReceipt(t *testing.T) {
	root := t.TempDir()
	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(root, "recorder.key")
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatal(err)
	}
	if err := signing.SavePublicKeyHexFromPrivateKey(priv, keyPath+".pub", 0o600); err != nil {
		t.Fatal(err)
	}
	dir, logPath := filepath.Join(root, "recorder"), filepath.Join(root, "audit.jsonl")
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, SignCheckpoints: true}, nil, priv)
	if err != nil {
		t.Fatal(err)
	}
	logger, err := audit.New(config.DefaultLogFormat, config.OutputFile, logPath, false, true)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.ResponseScanning.Action = config.ActionBlock
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	result := `{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"key ` + "AKIA" + "Z7VRSQ5TJN2XMPLQ" + `"}]}}` + "\n"
	var out bytes.Buffer
	_, err = mcp.ForwardScanned(transport.NewStdioReader(strings.NewReader(result)), transport.NewStdioWriter(&out), io.Discard, nil, mcp.MCPProxyOpts{
		Scanner: sc, AuditLogger: logger, Transport: "mcp_stdio",
		ReceiptEmitter: receipt.NewEmitter(receipt.EmitterConfig{Recorder: rec, PrivKey: priv, ConfigHash: "cfg"}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	logger.Close()

	printed := regexp.MustCompile(`pipelock explain (event req-[0-9a-f-]{36})`).FindStringSubmatch(out.String())
	if printed == nil {
		t.Fatalf("the refusal names no lookup command: %s", out.String())
	}
	cfgPath := filepath.Join(root, "pipelock.yaml")
	body := fmt.Sprintf("mode: balanced\nlogging:\n  output: file\n  file: %q\nflight_recorder:\n  enabled: true\n  dir: %q\n  signing_key_path: %q\n", logPath, dir, keyPath)
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	saved := filepath.Join(root, "event.json")
	text, err := runExplainCmd(t, append(strings.Fields(printed[1]), "--config", cfgPath, "--save-receipt", saved)...)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	data, err := os.ReadFile(filepath.Clean(saved))
	if err != nil {
		t.Fatal(err)
	}
	exported, err := receipt.Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := receipt.VerifyWithKey(exported, fmt.Sprintf("%x", []byte(pub))); err != nil {
		t.Fatal(err)
	}
	if ar := exported.ActionRecord; ar.Verdict != config.ActionBlock || ar.Layer != "mcp_response_scan" || ar.Target != "response:3" {
		t.Fatalf("exported the wrong decision: %+v", ar)
	}
}
