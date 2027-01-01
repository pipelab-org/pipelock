// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestCheckMCPDoorSetupScope(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "pinned"}}})
	if err != nil {
		t.Fatal(err)
	}
	var issuerRequests atomic.Int64
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		issuerRequests.Add(1)
	}))
	defer issuer.Close()

	const (
		jwtLabel           = "operator-pinned public JWKS"
		introspectionLabel = "online introspection"
		unreadable         = "is not a readable regular file"
		unusable           = "is readable but unusable"
		missing            = os.FileMode(0)
	)
	marker := "synthetic-material"

	for _, tc := range []struct {
		name, mode, content string
		perm                os.FileMode
		advisory            string
		posixOnly           bool
		redundantPath       bool
		externalLink        bool
		algorithms          string
	}{
		{name: "disabled", content: marker, perm: 0o600},
		{name: "jwt usable", mode: config.MCPDoorJWT, content: string(jwks), perm: 0o600},
		{name: "jwt usable with redundant path segment", mode: config.MCPDoorJWT, content: string(jwks), perm: 0o600, redundantPath: true},
		{name: "jwt usable world-readable", mode: config.MCPDoorJWT, content: string(jwks), perm: 0o644},
		{name: "jwt missing", mode: config.MCPDoorJWT, perm: missing, advisory: unreadable},
		{name: "jwt not a key set", mode: config.MCPDoorJWT, content: marker, perm: 0o600, advisory: unusable},
		{name: "jwt unusable with redundant path segment", mode: config.MCPDoorJWT, content: marker, perm: 0o600, advisory: unusable, redundantPath: true},
		{name: "introspection link outside directory", mode: config.MCPDoorIntrospection, content: marker, perm: 0o600, advisory: unusable, externalLink: true, posixOnly: true},
		{name: "jwt RSA key on an ML-DSA-only door", mode: config.MCPDoorJWT, content: string(jwks), perm: 0o600, advisory: unusable, algorithms: "[ML-DSA-87]"},
		{name: "jwt group-writable", mode: config.MCPDoorJWT, content: string(jwks), perm: 0o660, advisory: unusable, posixOnly: true},
		{name: "introspection usable", mode: config.MCPDoorIntrospection, content: marker, perm: 0o600},
		{name: "introspection usable with redundant path segment", mode: config.MCPDoorIntrospection, content: marker, perm: 0o600, redundantPath: true},
		{name: "introspection missing", mode: config.MCPDoorIntrospection, perm: missing, advisory: unreadable},
		{name: "introspection empty", mode: config.MCPDoorIntrospection, perm: 0o600, advisory: unusable},
		{name: "introspection world-readable", mode: config.MCPDoorIntrospection, content: marker, perm: 0o644, advisory: unusable, posixOnly: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.posixOnly && runtime.GOOS == "windows" {
				t.Skip("depends on POSIX mode bits")
			}
			dir := t.TempDir()
			file := filepath.Join(dir, "material")
			if tc.perm != missing {
				if err := os.WriteFile(file, []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(file, tc.perm); err != nil {
					t.Fatal(err)
				}
			}
			if tc.externalLink {
				link := filepath.Join(t.TempDir(), "link")
				if err := os.Symlink(file, link); err != nil {
					t.Fatal(err)
				}
				file = link
			}
			raw := "mcp_door:\n  enabled: false\n"
			if tc.mode != "" {
				raw = fmt.Sprintf("mcp_door:\n  enabled: true\n  mode: %s\n  issuer: %s\n  audience: https://mcp.vendor.example/mcp\n  enrollments:\n    - subject: caller\n      client_id: client\n", tc.mode, issuer.URL)
			}
			label, otherLabel := jwtLabel, introspectionLabel
			if tc.redundantPath {
				sep := string(filepath.Separator)
				file = dir + sep + "absent" + sep + ".." + sep + filepath.Base(file)
			}
			switch tc.mode {
			case config.MCPDoorJWT:
				raw += fmt.Sprintf("  jwks_file: %q\n", file)
				if tc.algorithms != "" {
					raw += "  signing_algorithms: " + tc.algorithms + "\n"
				}
			case config.MCPDoorIntrospection:
				label, otherLabel = introspectionLabel, jwtLabel
				raw += fmt.Sprintf("  introspection_url: %s/introspect\n  client_id: verifier\n  client_secret_file: %q\n", issuer.URL, file)
			}
			path := filepath.Join(dir, "door.yaml")
			if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := CheckCmd()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs([]string{"--config", path})
			if err := cmd.Execute(); err != nil {
				t.Fatalf("advisories must not change the exit status: %v: %s", err, out.String())
			}
			got := out.String()

			if strings.Contains(got, marker) {
				t.Fatalf("output exposes file contents: %s", got)
			}
			if n := issuerRequests.Load(); n != 0 {
				t.Fatalf("check sent %d requests to the issuer", n)
			}
			if tc.mode == "" {
				if strings.Contains(got, "MCP door") || strings.Contains(got, "mcp_door.") {
					t.Fatalf("disabled door changed the output: %s", got)
				}
				return
			}
			for _, want := range []string{label, "Verifier material", "Issuer acceptance", "OAuth discovery", "issuer reachability", "end-to-end calls: not tested"} {
				if !strings.Contains(got, want) {
					t.Errorf("missing %q: %s", want, got)
				}
			}
			if strings.Contains(got, otherLabel) {
				t.Errorf("names the other mode: %s", got)
			}
			for _, advisory := range []string{unreadable, unusable} {
				if strings.Contains(got, advisory) != (advisory == tc.advisory) {
					t.Errorf("advisory %q present = %t, want %t: %s", advisory, advisory != tc.advisory, advisory == tc.advisory, got)
				}
			}
			if tc.advisory == unusable {
				hints := []string{"non-empty", "one-line", "8192 bytes", "owner-only"}
				if tc.mode == config.MCPDoorJWT {
					hints = []string{"public key for RS256", "2048 bits", "distinct key IDs", "alg must be RS256", "use must be sig", "private key field"}
				}
				if tc.algorithms != "" {
					hints = []string{"public key for ML-DSA-87", "kty AKP", "alg ML-DSA-87", "private key field"}
					if strings.Contains(got, "RS256") {
						t.Errorf("an ML-DSA-only door was told to use RS256: %s", got)
					}
				}
				for _, hint := range append(hints, "symlink", "within its directory") {
					if !strings.Contains(got, hint) {
						t.Errorf("missing verifier guidance %q", hint)
					}
				}
			}
			if tc.advisory != "" && !strings.Contains(got, file) {
				t.Errorf("advisory does not name the file: %s", got)
			}
		})
	}
}
