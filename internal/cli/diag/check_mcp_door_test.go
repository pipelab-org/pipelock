// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckMCPDoorSetupScope(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "material")

	for _, tc := range []struct {
		name, settings, want, absent string
	}{
		{"disabled", "enabled: false", "", "MCP door"},
		{"jwt", fmt.Sprintf("enabled: true\n  mode: jwt\n  jwks_file: %q", file), "operator-pinned public JWKS", "online introspection"},
		{"introspection", fmt.Sprintf("enabled: true\n  mode: introspection\n  introspection_url: https://idp.vendor.example/introspect\n  client_id: verifier\n  client_secret_file: %q", file), "online introspection", "operator-pinned public JWKS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(file, []byte("synthetic-unusable-material"), 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, tc.name+".yaml")
			raw := "mcp_door:\n  " + tc.settings + "\n"
			if tc.name != "disabled" {
				raw += "  issuer: https://idp.vendor.example\n  audience: https://mcp.vendor.example/mcp\n  enrollments:\n    - subject: caller\n      client_id: client\n"
			}
			if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := CheckCmd()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs([]string{"--config", path})
			if err := cmd.Execute(); err != nil {
				t.Fatalf("%v: %s", err, out.String())
			}
			got := out.String()
			if strings.Contains(got, tc.absent) || strings.Contains(got, "synthetic-unusable-material") {
				t.Fatalf("unexpected output: %s", got)
			}
			if tc.want != "" {
				if err := os.Remove(file); err != nil {
					t.Fatal(err)
				}
				out.Reset()
				if err := cmd.Execute(); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(out.String(), "not a readable regular file") || !strings.Contains(out.String(), file) {
					t.Fatalf("missing file advisory: %s", out.String())
				}
				for _, want := range []string{tc.want, "file readability only", "OAuth discovery", "issuer reachability", "end-to-end", "not tested"} {
					if !strings.Contains(got, want) {
						t.Fatalf("missing %q: %s", want, got)
					}
				}
			}
		})
	}
}
