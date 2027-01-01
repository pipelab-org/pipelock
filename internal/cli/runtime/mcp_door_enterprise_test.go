//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package runtime

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMCPProxyApprovedDefinitionsEnterpriseProfileEnforceFalse(t *testing.T) {
	installListenerEdition(t)
	raw, _ := runtimeDoorConfig(t)
	const def = `{"inputSchema":{"type":"object"},"name":"echo"}`
	cfgYAML := "enforce: true\n" + raw + fmt.Sprintf(`agents:
  _default:
    enforce: false
mcp_session_binding:
  enabled: true
  unknown_tool_action: block
  no_baseline_action: block
mcp_tool_scanning:
  enabled: true
  action: block
  detect_drift: true
  new_tool_admission: withhold
  approved_definitions:
    demo:
      echo: "%x"
`, sha256.Sum256([]byte(def)))

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()

	_, err := startDoorCommand(t, writeDoorConfig(t, cfgYAML), up.URL, "--server-name", "demo")
	if err == nil || !strings.Contains(err.Error(), "approved_definitions") {
		t.Fatalf("expected approved_definitions startup refusal when enterprise _default profile sets enforce: false, got: %v", err)
	}
}
