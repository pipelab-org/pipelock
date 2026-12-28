// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"
)

// The reason of a refused query address can hold the address or, in older logs,
// the key the caller chose. Neither may reach an early audit line or a summary.
func TestQueryDestinationReasonsLeaveOutCallerText(t *testing.T) {
	const marker = "caller-marker"
	for _, tc := range []struct {
		name, reason, audit, origin string
		database                    bool
	}{
		{
			name:   "nested URL",
			reason: "nested URL in query parameter at position 2: domain blocked: " + marker + ".example matches *.example",
			audit:  "nested URL in query parameter at position 2: destination check refused the address",
			origin: "nested URL in query parameter at position 2",
		},
		{
			name:   "nested URL with a quoted key",
			reason: `nested URL in query parameter "` + marker + `": domain blocked: blocked.example matches *.example`,
			origin: "nested URL in query parameter",
		},
		{
			name:     "database address",
			reason:   "database URI query value points to IP literal host 192.0.2.7 " + marker,
			audit:    "database URI query value points to a restricted destination",
			origin:   "database URI query value points to ",
			database: true,
		},
		{name: "address of the request itself", reason: "domain blocked: " + marker + ".example matches *.example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			audit, ok := URLAuditQueryReason(tc.reason)
			if audit != tc.audit || ok != (tc.audit != "") {
				t.Errorf("audit reason = %q, %t, want %q", audit, ok, tc.audit)
			}
			origin, database, ok := URLQueryDestinationOrigin(tc.reason)
			if origin != tc.origin || database != tc.database || ok != (tc.origin != "") {
				t.Errorf("origin = %q, %t, %t, want %q, %t", origin, database, ok, tc.origin, tc.database)
			}
			if strings.Contains(audit+origin, marker) {
				t.Errorf("caller text kept: audit %q, origin %q", audit, origin)
			}
		})
	}
}
