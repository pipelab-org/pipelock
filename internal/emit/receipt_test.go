// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package emit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
)

func TestReceiptCorrelationFormats(t *testing.T) {
	e := Event{Type: "blocked", Severity: SeverityWarn, Timestamp: time.Unix(1, 0).UTC(), InstanceID: "edge", Fields: map[string]any{"request_id": "req-1"}}
	for _, linked := range []bool{false, true} {
		if linked {
			e.Fields["action_id"] = "act-1"
			e.Fields["policy_hash"] = strings.Repeat("a", 64)
		}
		j, _, err := formatEvent(e, FormatJSON, "1")
		if err != nil {
			t.Fatal(err)
		}
		c := FormatCEFEvent(e, "1")
		o := FormatOCSFEvent(e, "1")
		record := new(OTLPSink).eventToLogRecord(e)
		p, err := protojson.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		var finding ocsfDetectionFinding
		if err := json.Unmarshal([]byte(o), &finding); err != nil {
			t.Fatal(err)
		}
		extra, ok := finding.Unmapped["pipelock"].(map[string]any)
		if !ok || finding.ActionID != 2 || finding.Metadata.Version != "1.8.0" {
			t.Fatalf("OCSF schema: %s", o)
		}
		attrs := map[string]string{}
		for _, attr := range record.Attributes {
			attrs[attr.Key] = attr.Value.GetStringValue()
		}
		var payload webhookPayload
		if err := json.Unmarshal(j, &payload); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"request_id", "action_id", "policy_hash"} {
			want, present := e.Fields[key].(string)
			got, found := attrs[key]
			if payload.Fields[key] != e.Fields[key] || got != want || present != found {
				t.Fatalf("lost %s: %s %s", key, j, p)
			}
			if key != "request_id" && extra[key] != e.Fields[key] {
				t.Fatalf("OCSF %s: %s", key, o)
			}
		}
		if !strings.Contains(c, "dvchost=edge ") || !strings.Contains(c, "pipelockInstance=edge ") {
			t.Fatal(c)
		}
		if linked {
			if finding.FindingInfo.UID != "act-1" || !strings.Contains(c, "externalId=act-1 ") || !strings.Contains(c, "pipelockRequestId=req-1 ") || !strings.Contains(c, "pipelockPolicyHash="+strings.Repeat("a", 64)) {
				t.Fatalf("linked: %s %s", c, o)
			}
		} else if finding.FindingInfo.UID != "9d8e3a4e24578d8ccd9aa284c7c5a3ab536ef3275ef933768b3ac7c51edbdf51" || !strings.Contains(c, "externalId=req-1 ") || attrs["action_id"] != "" {
			t.Fatalf("unlinked: %s %s", c, o)
		}
		t.Logf("%s\n%s\n%s\n%s", j, c, o, p)
	}
}
