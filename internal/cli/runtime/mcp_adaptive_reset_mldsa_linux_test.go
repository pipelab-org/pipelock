// Copyright 2027 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestMCPProxyCmdRequiresAdaptiveResetMLDSASignature(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	publicPath := filepath.Join(dir, "authority.pub")
	if err := signing.SavePublicKey(pub, publicPath); err != nil {
		t.Fatal(err)
	}
	partnerPath := filepath.Join(dir, "authority.mldsa.json")
	pin, err := pqsig.GenerateKeyFile(partnerPath, "mcp-reset-authority")
	if err != nil {
		t.Fatal(err)
	}
	partner, err := pqsig.LoadKeyFile(partnerPath, "mcp-reset-authority")
	if err != nil {
		t.Fatal(err)
	}
	pinPath := filepath.Join(dir, "authority.mldsa.pub")
	if err := os.WriteFile(pinPath, []byte(pin+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resetPath := filepath.Join(dir, "reset.json")
	configPath := writeServerTestConfig(t, "session_profiling:\n  enabled: true\nadaptive_enforcement:\n  enabled: true\n")
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Deadline(30*time.Second))
	defer cancel()
	in, send := io.Pipe()
	stopClosing := context.AfterFunc(ctx, func() { _ = in.CloseWithError(ctx.Err()) })
	defer stopClosing()
	defer func() { _ = in.Close() }()
	defer func() { _ = send.Close() }()
	cmd := mcpProxyCmd()
	cmd.SetContext(ctx)
	cmd.SetIn(in)
	var stdout, stderr syncBuffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	defer func() {
		if t.Failed() {
			t.Logf("proxy stderr:\n%s\nstdout:\n%s", stderr.String(), stdout.String())
		}
	}()
	const target = "mcp://api.vendor.example"
	cmd.SetArgs([]string{
		"--config", configPath,
		"--adaptive-reset-file", resetPath,
		"--adaptive-reset-authority-public-key-file", publicPath,
		"--adaptive-reset-authority-mldsa-public-key-file", pinPath,
		"--adaptive-reset-target", target,
		"--", "sh", "-c", `while IFS= read -r request; do printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hello"}]}}'; done`,
	})
	done := make(chan error, 1)
	go func() { done <- cmd.Execute() }()
	t.Cleanup(func() {
		cancel()
		_ = send.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Logf("proxy exit after cancellation: %v", err)
			}
		case <-time.After(testwait.Deadline(10 * time.Second)):
			t.Error("MCP proxy did not stop")
		}
	})
	var instance string
	binding := regexp.MustCompile(`MCP reset authority target="[^"]+" instance="([^"]+)" epoch=0`)
	testwait.For(t, 10*time.Second, func() bool {
		select {
		case err := <-done:
			done <- err
			t.Fatalf("proxy stopped before reporting its binding: %v", err)
		default:
		}
		match := binding.FindStringSubmatch(stderr.String())
		if len(match) == 2 {
			instance = match[1]
		}
		return instance != ""
	}, "adaptive reset instance binding")
	for _, key := range []*pqsig.PrivateKey{nil, partner} {
		nonce, err := mcp.NewResetNonce()
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		delegation, err := mcp.MintResetDelegation(priv, mcp.ResetDelegationRequest{
			Issuer: "operator", Kind: mcp.ResetKindAdaptive, Target: target,
			InstanceID: instance, Epoch: 0, IssuedAt: now,
			ExpiresAt: now.Add(time.Minute), Nonce: nonce, MLDSAKey: key,
		})
		if err != nil {
			t.Fatal(err)
		}
		data, err := mcp.MarshalResetDelegation(delegation)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(resetPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprintln(send, `{"jsonrpc":"2.0","id":1,"method":"ping"}`); err != nil {
			t.Fatal(err)
		}
		if key == nil {
			testwait.For(t, 10*time.Second, func() bool {
				return stderr.contains(string(mcp.ResetAuthorityMissingMLDSA))
			}, "classical-only reset rejection")
			if stderr.contains("adaptive enforcement reset by operator") {
				t.Fatal("classical-only delegation reset the session")
			}
		} else {
			testwait.For(t, 10*time.Second, func() bool {
				return stderr.contains("adaptive enforcement reset by operator")
			}, "dual-signed reset acceptance")
			if _, err := os.Stat(resetPath); !os.IsNotExist(err) {
				t.Fatalf("accepted reset was not consumed: %v", err)
			}
		}
	}
}
