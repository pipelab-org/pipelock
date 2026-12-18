// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package emit

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/luckyPipewrench/pipelock/internal/emitformat"
)

const (
	FormatJSON = emitformat.JSON
	FormatCEF  = emitformat.CEF
	FormatOCSF = emitformat.OCSF

	cefVersion       = "0"
	cefDeviceVendor  = "Pipelock"
	cefDeviceProduct = "Pipelock"
	fieldReason      = "reason"
)

// FormatCEFEvent renders an event as one ArcSight Common Event Format line.
func FormatCEFEvent(event Event, deviceVersion string) string {
	if deviceVersion == "" {
		deviceVersion = "unknown"
	}

	extension := cefExtension(event)

	header := []string{
		"CEF:" + cefVersion,
		cefEscapeHeader(cefDeviceVendor),
		cefEscapeHeader(cefDeviceProduct),
		cefEscapeHeader(deviceVersion),
		cefEscapeHeader(event.Type),
		cefEscapeHeader(cefName(event)),
		fmt.Sprintf("%d", cefSeverity(event.Severity)),
	}
	return strings.Join(header, "|") + "|" + extension
}

func cefName(event Event) string {
	if reason, ok := event.Fields[fieldReason].(string); ok && reason != "" {
		return event.Type + ": " + reason
	}
	if scanner, ok := event.Fields[fieldScanner].(string); ok && scanner != "" {
		return event.Type + ": " + scanner
	}
	return event.Type
}

func cefSeverity(sev Severity) int {
	switch sev {
	case SeverityCritical:
		return 10
	case SeverityWarn:
		return 6
	default:
		return 3
	}
}

func cefExtension(event Event) string {
	values := map[string]string{
		"rt":               event.Timestamp.UTC().Format(time.RFC3339Nano),
		"pipelockEvent":    event.Type,
		"pipelockSeverity": event.Severity.String(),
	}
	if event.InstanceID != "" {
		values["pipelockInstance"] = event.InstanceID
		values["dvchost"] = event.InstanceID
	}
	if action := eventAction(event); action != "" {
		values["act"] = action
	}
	if decisionType := eventDecisionType(event); decisionType != "" {
		values["cat"] = decisionType
	}
	// CEF suser is the source USER. Only a label whose provenance is trusted
	// for identity may populate it; a caller-supplied name would otherwise
	// become an authenticated-looking username in the customer SIEM. The
	// untrusted label is still reported below as a Pipelock-namespaced
	// advisory pair so operators keep visibility without false attribution.
	if agent, auth, trusted := eventAgentIdentity(event); agent != "" {
		if trusted {
			values["suser"] = agent
		} else {
			values[cefUntrustedAgentLabelKey] = agent
			values[cefUntrustedAgentAuthKey] = auth
		}
	}

	if id, ok := event.Fields["action_id"].(string); ok && id != "" {
		values["externalId"] = id
		if req, ok := event.Fields["request_id"].(string); ok && req != "" {
			values["pipelockRequestId"] = req
		}
	}
	for _, key := range sortedKeys(event.Fields) {
		if isAgentIdentityField(key) {
			continue
		}
		value := event.Fields[key]
		cefKey, ok := cefFieldKey(key)
		if !ok {
			continue
		}
		if _, exists := values[cefKey]; exists {
			continue
		}
		rendered := cefFieldValue(value)
		if rendered == "" {
			continue
		}
		values[cefKey] = rendered
	}

	if _, ok := values[cefCorrelationKey]; ok {
		values[cefCorrelationLabelKey] = cefCorrelationLabel
	}

	keys := sortedKeys(values)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+cefEscapeExtension(values[key]))
	}
	return strings.Join(parts, " ")
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

const (
	cefUntrustedAgentLabelKey = "pipelockAgentLabel"
	cefUntrustedAgentAuthKey  = "pipelockAgentAuth"

	// cefCorrelationKey carries the client correlation tag in the CEF
	// custom-string slot after cs1 (scanner) and cs2 (pattern). Unlike those
	// two, its meaning is not inferable from the value, so it is paired with
	// the standard csNLabel key.
	cefCorrelationKey      = "cs3"
	cefCorrelationLabelKey = "cs3Label"
	cefCorrelationLabel    = "correlationId"
)

func cefFieldKey(key string) (string, bool) {
	switch key {
	case "action", "decision":
		return "act", true
	case "agent", "identity", "actor", "principal":
		return "suser", true
	case "client_ip":
		return "src", true
	case "method":
		return "requestMethod", true
	case "request_id":
		return "externalId", true
	case FieldCorrelationID:
		return cefCorrelationKey, true
	case "url":
		return "request", true
	case "target", "resource":
		return "destinationServiceName", true
	case fieldReason, "error":
		return "msg", true
	case "scanner":
		return "cs1", true
	case "pattern":
		return "cs2", true
	case "decision_type":
		return "cat", true
	default:
		safe := cefCustomKey(key)
		return safe, safe != ""
	}
}

func cefCustomKey(key string) string {
	var b strings.Builder
	b.WriteString("pipelock")
	upperNext := true
	for _, r := range key {
		if r == '_' || r == '-' || r == '.' || unicode.IsSpace(r) {
			upperNext = true
			continue
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			continue
		}
		if upperNext {
			b.WriteRune(unicode.ToUpper(r))
			upperNext = false
			continue
		}
		b.WriteRune(r)
	}
	if b.Len() == len("pipelock") {
		return ""
	}
	return b.String()
}

func cefFieldValue(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case fmt.Stringer:
		return v.String()
	case []string:
		return strings.Join(v, ",")
	case []any:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			parts = append(parts, fmt.Sprint(item))
		}
		return strings.Join(parts, ",")
	default:
		return fmt.Sprint(v)
	}
}

func cefEscapeHeader(s string) string {
	// Bound before escaping: escaping can only expand, so capping the input
	// keeps the emitted field bounded by the cap plus escape overhead.
	s = boundEventString(s)
	return cefEscape(s)
}

func cefEscapeExtension(s string) string {
	// Bound before escaping: escaping can only expand, so capping the input
	// keeps the emitted field bounded by the cap plus escape overhead.
	s = boundEventString(s)
	return cefEscape(s)
}

func cefEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '|':
			b.WriteString(`\|`)
		case '=':
			b.WriteString(`\=`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if unicode.IsControl(r) {
				_, _ = fmt.Fprintf(&b, `\u%04X`, r)
				continue
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}
