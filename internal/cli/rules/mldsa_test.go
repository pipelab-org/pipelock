// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	domrules "github.com/luckyPipewrench/pipelock/internal/rules"
)

func TestRulesMLDSARemoteInstallAndRepair(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "key")
	pin, err := pqsig.GenerateKeyFile(keyPath, "rules-official-signing")
	if err != nil {
		t.Fatal(err)
	}
	pqKey, err := pqsig.LoadKeyFile(keyPath, "rules-official-signing")
	if err != nil {
		t.Fatal(err)
	}
	data := []byte(validBundleYAML)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, data))
	line, err := domrules.BundleSignatureDomain.Sign(pqKey, data)
	if err != nil {
		t.Fatal(err)
	}
	companion := []byte(line + "\n")

	var available atomic.Bool
	var companionGets atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case testBundlePath:
			_, _ = w.Write(data)
		case testBundlePath + ".sig":
			_, _ = io.WriteString(w, sig)
		case testBundlePath + domrules.MLDSASignatureSuffix:
			companionGets.Add(1)
			if !available.Load() {
				http.NotFound(w, req)
				return
			}
			_, _ = w.Write(companion)
		default:
			http.NotFound(w, req)
		}
	}))
	defer server.Close()
	priorClient := httpsOnlyClient
	httpsOnlyClient = server.Client()
	t.Cleanup(func() { httpsOnlyClient = priorClient })

	dir := t.TempDir()
	cfgFile := filepath.Join(t.TempDir(), "config.yaml")
	setPin := func(pin string) {
		t.Helper()
		data := "rules:\n  trust_embedded_keys: false\n  trusted_keys:\n    - name: publisher\n      public_key: " + hex.EncodeToString(pub) + "\n      mldsa_public_key: " + pin + "\n"
		if err := os.WriteFile(cfgFile, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	install := func(dir string) error {
		return installRemote(installRemoteOptions{out: io.Discard, stderr: io.Discard, rulesDir: dir, bundleURL: server.URL + testBundlePath, configFile: cfgFile})
	}

	setPin("")
	if err := install(dir); err != nil {
		t.Fatalf("install with no pin and no companion: %v", err)
	}
	if got := companionGets.Load(); got != 0 {
		t.Fatalf("unpinned signer fetched companion %d times", got)
	}

	setPin(pin)
	if err := install(t.TempDir()); err == nil || !strings.Contains(err.Error(), "404") ||
		!strings.Contains(err.Error(), domrules.MLDSASignatureFilename) {
		t.Fatalf("required remote companion 404: %v", err)
	}

	opts := updateBundleOpts{
		Out: io.Discard, RulesDir: dir, Name: testBundleName, AllowUnversioned: true,
		Policy: domrules.TrustPolicy{TrustedKeys: []config.TrustedKey{{Name: "publisher", PublicKey: hex.EncodeToString(pub), MLDSAPublicKey: pin}}},
	}
	bundleDir := filepath.Join(dir, testBundleName)
	companionPath := filepath.Join(bundleDir, domrules.MLDSASignatureFilename)
	verify := func() (string, error) {
		var output bytes.Buffer
		cmd := rulesVerifyCmd()
		cmd.SetArgs([]string{"--rules-dir", dir, "--config", cfgFile})
		cmd.SetOut(&output)
		cmd.SetErr(io.Discard)
		err := cmd.Execute()
		return output.String(), err
	}

	for _, step := range []string{"install at the same manifest version", "repair a deleted companion"} {
		t.Run(step, func(t *testing.T) {
			available.Store(true)
			if err := updateBundle(opts); err != nil {
				t.Fatal(err)
			}
			got, err := domrules.ReadMLDSASignature(companionPath)
			if err != nil || !bytes.Equal(got, companion) {
				t.Fatalf("wrong installed companion; read error %v", err)
			}
			lf, err := domrules.ReadLockFile(filepath.Join(bundleDir, "bundle.lock"))
			if err != nil || lf.MLDSASignerID != pqsig.KeyID(pqKey.PublicKey()) {
				t.Fatalf("lock %+v, err %v", lf, err)
			}
			if err := domrules.VerifyIntegrityWithPolicy(bundleDir, lf.Unsigned, lf.SignerFingerprint, lf.BundleSHA256, opts.Policy); err != nil {
				t.Fatal(err)
			}
			if out, err := verify(); err != nil || !strings.Contains(out, "signature OK") {
				t.Fatalf("rules verify after update: %v, %s", err, out)
			}

			if err := os.Remove(companionPath); err != nil {
				t.Fatal(err)
			}
			if err := domrules.VerifyIntegrityWithPolicy(bundleDir, lf.Unsigned, lf.SignerFingerprint, lf.BundleSHA256, opts.Policy); err == nil {
				t.Fatal("integrity accepted deleted companion")
			}
			if out, err := verify(); err == nil || !strings.Contains(out, domrules.MLDSASignatureFilename) {
				t.Fatalf("rules verify after deletion: %v, %s", err, out)
			}
		})
	}

	// Restore valid state, then verify a failed update preserves the installed bundle and companion.
	available.Store(true)
	if err := updateBundle(opts); err != nil {
		t.Fatal(err)
	}
	available.Store(false)
	if err := updateBundle(opts); err == nil {
		t.Fatal("expected failed update when companion returns 404")
	}
	got, err := domrules.ReadMLDSASignature(companionPath)
	if err != nil || !bytes.Equal(got, companion) {
		t.Fatalf("failed update damaged installed companion: %v", err)
	}
	if out, err := verify(); err != nil || !strings.Contains(out, "signature OK") {
		t.Fatalf("installed bundle should remain intact after failed update: %v, %s", err, out)
	}
}

func TestBundleSidecarURLQueryAddressed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		source string
		suffix string
		want   string
	}{
		{
			name:   "plain path",
			source: "https://rules.vendor.example/bundles/bundle.yaml",
			suffix: ".sig",
			want:   "https://rules.vendor.example/bundles/bundle.yaml.sig",
		},
		{
			name:   "path with query parameter",
			source: "https://rules.vendor.example/bundles/bundle.yaml?version=2026",
			suffix: domrules.MLDSASignatureSuffix,
			want:   "https://rules.vendor.example/bundles/bundle.yaml.sig.mldsa?version=2026",
		},
		{
			name:   "query-addressed manifest ed25519 sig",
			source: "https://rules.vendor.example/download?file=bundle.yaml",
			suffix: ".sig",
			want:   "https://rules.vendor.example/download?file=bundle.yaml.sig",
		},
		{
			name:   "query-addressed manifest mldsa companion",
			source: "https://rules.vendor.example/download?file=bundle.yaml",
			suffix: domrules.MLDSASignatureSuffix,
			want:   "https://rules.vendor.example/download?file=bundle.yaml.sig.mldsa",
		},
		{
			name:   "extensionless query-addressed manifest",
			source: "https://rules.vendor.example/download?file=rules",
			suffix: ".sig",
			want:   "https://rules.vendor.example/download?file=rules.sig",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := bundleSidecarURL(tc.source, tc.suffix)
			if err != nil {
				t.Fatalf("bundleSidecarURL(%q, %q): %v", tc.source, tc.suffix, err)
			}
			if got != tc.want {
				t.Fatalf("bundleSidecarURL(%q, %q) = %q, want %q", tc.source, tc.suffix, got, tc.want)
			}
		})
	}
}
