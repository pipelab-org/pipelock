// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// credentialRequestFamilyRevision is the detector revision of the Credential
// Request Directive patterns. An acknowledgment binds the revision its
// occurrences were produced by. Bump it for any semantic change to the
// family's patterns, which invalidates every acknowledgment of the finding;
// TestCredentialRequestFamilyRevisionGuard fails until the bump is made.
// Revision 2: the family's patterns became markup tolerant, so emphasis and
// code markers between words match like the plain sentence.
const credentialRequestFamilyRevision = 2

// Credential acknowledgment outcomes, recorded on the tool's match.
const (
	CredentialAckAcknowledged       = "acknowledged"
	CredentialAckExpired            = "expired"
	CredentialAckBindingMismatch    = "binding_mismatch"
	CredentialAckBindingKeyChanged  = "binding_key_changed"
	CredentialAckBindingModeChanged = "binding_mode_mismatch"
	CredentialAckRevisionChanged    = "revision_changed"
	CredentialAckToolChanged        = "tool_changed"
	CredentialAckUnattributable     = "unattributable"
	CredentialAckOccurrencesChanged = "occurrences_changed"
	CredentialAckFieldChanged       = "field_changed"
)

// ServerBindingDigest returns the digest an acknowledgment's
// server_binding_sha256 must equal. kind names the transport
// ("subprocess" or "upstream") and parts are its identity: the launch command
// and arguments, or the upstream URL. Each part is length-prefixed so no two
// different part lists share a digest.
func ServerBindingDigest(kind string, parts ...string) string {
	h := sha256.New()
	write := func(s string) {
		_, _ = fmt.Fprintf(h, "%d:", len(s))
		_, _ = h.Write([]byte(s))
	}
	write("pipelock-mcp-server-binding-v1")
	write(kind)
	for _, p := range parts {
		write(p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// UpstreamBindingDigest is the transport binding digest for a configured
// upstream URL. Every part that can select a different destination, tenant
// or principal is bound: scheme and host (lowercased, as they are
// case-insensitive), user info, an opaque part, the escaped path, whether an
// empty query was written ("/mcp?" is a different request target from
// "/mcp"), the raw query exactly as written including parameter order, and the
// fragment. The digest is unkeyed: anyone holding it can test a guessed
// credential offline, so it is not confidential and is never written to
// logs or candidates. Not printing the raw bytes does not protect a short
// or guessable secret. A URL that does not parse is bound by its exact bytes.
func UpstreamBindingDigest(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ServerBindingDigest("upstream-raw", raw)
	}
	userinfo := ""
	if u.User != nil {
		userinfo = u.User.String()
	}
	return ServerBindingDigest("upstream", strings.ToLower(u.Scheme), strings.ToLower(u.Host), userinfo, u.Opaque, u.EscapedPath(), strconv.FormatBool(u.ForceQuery), u.RawQuery, u.EscapedFragment())
}

// CredentialAckSet is the configured acknowledgments together with the
// deployment key their bindings are keyed with. Keeping both in one value
// means a configuration copied for one transport cannot carry the entries
// without the key; a set with no usable key matches nothing.
type CredentialAckSet struct {
	Entries []config.MCPAcknowledgedFinding
	key     []byte
	keyID   string
	revoked atomic.Bool
}

// Revoke stops the set's key from validating any entry, permanently. Every
// configuration copy shares the set, so revocation reaches all of them at
// once and cannot fail. A later configuration builds a new set.
func (s *CredentialAckSet) Revoke() {
	if s != nil {
		s.revoked.Store(true)
	}
}

const (
	ackBindingDomainV1                     = "pipelock-mcp-ack-binding-v1"
	ackBindingDomainVerifiedLocalSessionV1 = "pipelock-mcp-ack-binding-verified-local-session-v1"
	ackIdentifierDomainV1                  = "pipelock-mcp-ack-key-id-v1"
)

// ackBindingDomain returns the HMAC domain for a binding mode. Each mode has
// its own domain, so a keyed binding minted for one mode never equals the
// keyed form of any digest under the other. An unknown mode has no domain and
// therefore no keyed binding.
func ackBindingDomain(mode string) string {
	switch mode {
	case "", config.MCPAckBindingModeTransportV2:
		return ackBindingDomainV1
	case config.MCPAckBindingModeVerifiedLocalSession:
		return ackBindingDomainVerifiedLocalSessionV1
	default:
		return ""
	}
}

// NewCredentialAckSet pairs entries with the pinned acknowledgment key. A
// key shorter than config.MinMCPAckKeyBytes is dropped, so every entry
// refuses rather than being checked with a guessable key.
func NewCredentialAckSet(entries []config.MCPAcknowledgedFinding, key []byte) *CredentialAckSet {
	if len(entries) == 0 && len(key) == 0 {
		return nil
	}
	set := &CredentialAckSet{Entries: entries}
	if len(key) >= config.MinMCPAckKeyBytes {
		set.key = append([]byte(nil), key...)
		mac := hmac.New(sha256.New, set.key)
		_, _ = mac.Write([]byte(ackIdentifierDomainV1))
		set.keyID = hex.EncodeToString(mac.Sum(nil)[:8])
	}
	return set
}

// Revoked reports whether Revoke has been called on the set.
func (s *CredentialAckSet) Revoked() bool {
	return s != nil && s.revoked.Load()
}

// keyedBinding returns the exported form of an exact binding digest for mode:
// hmac-sha256-v1:<key id>:<HMAC-SHA256 over the mode's domain and the digest>.
// It returns "" with no key, no digest, an unknown mode or a revoked set,
// which no entry can equal.
func (s *CredentialAckSet) keyedBinding(mode, digest string) string {
	if s == nil || len(s.key) == 0 || digest == "" || s.revoked.Load() {
		return ""
	}
	domain := ackBindingDomain(mode)
	if domain == "" {
		return ""
	}
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write([]byte(domain))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(strings.ToLower(digest)))
	return config.MCPAckBindingHMACPrefix + s.keyID + ":" + hex.EncodeToString(mac.Sum(nil))
}

// bindingOutcome compares an entry's keyed binding with the transport's.
// An entry written under another key reports the rotation; any other
// difference is a binding mismatch. Both refuse.
func (s *CredentialAckSet) bindingOutcome(mode, entryBinding, digest string) string {
	want := s.keyedBinding(mode, digest)
	if want == "" {
		return CredentialAckBindingMismatch
	}
	if !strings.HasPrefix(entryBinding, config.MCPAckBindingHMACPrefix+s.keyID+":") {
		return CredentialAckBindingKeyChanged
	}
	if !hmac.Equal([]byte(entryBinding), []byte(want)) {
		return CredentialAckBindingMismatch
	}
	return ""
}

// WithServer returns a copy of c bound to the configured server name and
// transport binding that acknowledgments are matched against. The name comes
// from the operator's configuration, never from the upstream's serverInfo.
func (c *ToolScanConfig) WithServer(name, binding string) *ToolScanConfig {
	return c.WithServerMode(name, binding, "", "")
}

// WithServerMode is WithServer for a launch that names its binding mode and,
// for a registered identity, its revision. An empty mode is
// config.MCPAckBindingModeTransportV2; entries are matched only when their
// server_binding_mode equals the launch's mode.
func (c *ToolScanConfig) WithServerMode(name, binding, mode, revision string) *ToolScanConfig {
	if c == nil {
		return nil
	}
	cp := *c
	cp.ServerName = name
	cp.ServerBindingSHA256 = binding
	cp.ServerBindingMode = mode
	cp.ServerRevision = revision
	return &cp
}

// launchBindingMode is the launch's effective binding mode, with the empty
// value normalized to transport-v2.
func (c *ToolScanConfig) launchBindingMode() string {
	if c == nil || c.ServerBindingMode == "" {
		return config.MCPAckBindingModeTransportV2
	}
	return c.ServerBindingMode
}

// MatchesDefinition compares an operator approval with the entire received definition.
func (t ToolDef) MatchesDefinition(digest string) bool {
	got, ok := completeToolDigest(t)
	return ok && got == digest
}

// completeToolDigest is the SHA-256 of the whole tool definition as received,
// in canonical JSON: every member, including _meta and any provenance it
// carries. It is separate from the drift hash and from the provenance signing
// digest, both of which deliberately cover less. A definition that has no raw
// bytes or is ambiguous JSON has no digest and cannot be acknowledged.
func completeToolDigest(t ToolDef) (string, bool) {
	canonical, err := strictCanonicalToolJSON(t.raw)
	if err != nil {
		return "", false
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), true
}

// strictCanonicalToolJSON re-encodes a tool definition with sorted object keys
// and numbers exactly as written. It refuses anything a reviewer could read
// two ways: a duplicate member name at any depth (decoders disagree on which
// copy wins, and a map would silently drop one), a top level that is not an
// object, and trailing data after it. It is used only to decide whether an
// acknowledgment may apply.
func strictCanonicalToolJSON(raw []byte) ([]byte, error) {
	// Invalid UTF-8, a lone surrogate escape and U+FFFD itself all decode to
	// U+FFFD, so their canonical forms would collide while the forwarded
	// bytes differ. Refuse them: such a definition cannot be acknowledged.
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("tool definition is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	first, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := first.(json.Delim); !ok || d != '{' {
		return nil, fmt.Errorf("tool definition is not a JSON object")
	}
	var out bytes.Buffer
	if err := canonicalObject(dec, &out, 0); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err == nil {
		return nil, fmt.Errorf("trailing data after the tool definition")
	} else if !errors.Is(err, io.EOF) {
		return nil, err
	}
	return out.Bytes(), nil
}

const maxCanonicalToolDepth = 256

// canonicalObject consumes an object whose opening brace was already read.
func canonicalObject(dec *json.Decoder, out *bytes.Buffer, depth int) error {
	if depth > maxCanonicalToolDepth {
		return fmt.Errorf("tool definition nests too deeply")
	}
	members := make(map[string][]byte)
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			return fmt.Errorf("object key is not a string")
		}
		if strings.ContainsRune(key, utf8.RuneError) {
			return fmt.Errorf("object key decodes to U+FFFD")
		}
		if _, dup := members[key]; dup {
			return fmt.Errorf("duplicate member %q", key)
		}
		var value bytes.Buffer
		if err := canonicalValue(dec, &value, depth+1); err != nil {
			return err
		}
		members[key] = value.Bytes()
	}
	if _, err := dec.Token(); err != nil { // closing brace
		return err
	}
	keys := make([]string, 0, len(members))
	for k := range members {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			out.WriteByte(',')
		}
		enc, err := json.Marshal(k)
		if err != nil {
			return err
		}
		out.Write(enc)
		out.WriteByte(':')
		out.Write(members[k])
	}
	out.WriteByte('}')
	return nil
}

func canonicalValue(dec *json.Decoder, out *bytes.Buffer, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			return canonicalObject(dec, out, depth)
		case '[':
			if depth > maxCanonicalToolDepth {
				return fmt.Errorf("tool definition nests too deeply")
			}
			out.WriteByte('[')
			for i := 0; dec.More(); i++ {
				if i > 0 {
					out.WriteByte(',')
				}
				if err := canonicalValue(dec, out, depth+1); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil { // closing bracket
				return err
			}
			out.WriteByte(']')
			return nil
		default:
			return fmt.Errorf("unexpected delimiter %q", v)
		}
	case json.Number:
		out.WriteString(v.String())
	case string:
		if strings.ContainsRune(v, utf8.RuneError) {
			return fmt.Errorf("string value decodes to U+FFFD")
		}
		enc, err := json.Marshal(v)
		if err != nil {
			return err
		}
		out.Write(enc)
	default:
		enc, err := json.Marshal(v)
		if err != nil {
			return err
		}
		out.Write(enc)
	}
	return nil
}

// toolFieldText resolves an RFC 6901 pointer against the raw tool definition
// and returns the string it names.
func toolFieldText(t ToolDef, pointer string) (string, bool) {
	if len(t.raw) == 0 || !strings.HasPrefix(pointer, "/") {
		return "", false
	}
	dec := json.NewDecoder(bytes.NewReader(t.raw))
	dec.UseNumber()
	var node any
	if err := dec.Decode(&node); err != nil {
		return "", false
	}
	for _, tok := range strings.Split(pointer[1:], "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		switch n := node.(type) {
		case map[string]any:
			child, ok := n[tok]
			if !ok {
				return "", false
			}
			node = child
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(n) || strconv.Itoa(i) != tok {
				return "", false
			}
			node = n[i]
		default:
			return "", false
		}
	}
	s, ok := node.(string)
	return s, ok
}

func ackOccurrenceKey(field string, pattern, ordinal, start, end int, match string) string {
	return fmt.Sprintf("%s\x00%d\x00%d\x00%d\x00%d\x00%s", field, pattern, ordinal, start, end, strings.ToLower(match))
}

// CoversServer reports whether any entry is about a tool of the named server.
// Entries for other servers are never looked up, so nothing is checked for them.
func (s *CredentialAckSet) CoversServer(name string) bool {
	return s != nil && name != "" && slices.ContainsFunc(s.Entries, func(e config.MCPAcknowledgedFinding) bool {
		return e.Server == name && e.Finding == config.MCPAckFindingRequestDirective
	})
}

// findCredentialAck returns the configured acknowledgment for this server,
// tool and finding, if any. At most one exists; load validation refuses
// duplicates.
func findCredentialAck(cfg *ToolScanConfig, toolName string) (config.MCPAcknowledgedFinding, bool) {
	if cfg == nil || cfg.ServerName == "" {
		return config.MCPAcknowledgedFinding{}, false
	}
	if cfg.CredentialAcks == nil {
		return config.MCPAcknowledgedFinding{}, false
	}
	for _, e := range cfg.CredentialAcks.Entries {
		if e.Server == cfg.ServerName && e.Tool == toolName && e.Finding == config.MCPAckFindingRequestDirective {
			return e, true
		}
	}
	return config.MCPAcknowledgedFinding{}, false
}

// evaluateCredentialAck decides whether entry acknowledges every Credential
// Request Directive occurrence in tool. att must be the attribution of the
// exact text, spans and normalized string the detector matched. The first
// failing check names the outcome; only CredentialAckAcknowledged applies.
func evaluateCredentialAck(entry config.MCPAcknowledgedFinding, cfg *ToolScanConfig, tool ToolDef, att credentialRequestAttribution, now time.Time) string {
	if !config.MCPAckActive(entry, now) {
		return CredentialAckExpired
	}
	mode := cfg.launchBindingMode()
	if config.MCPAckBindingMode(entry) != mode {
		return CredentialAckBindingModeChanged
	}
	if outcome := cfg.CredentialAcks.bindingOutcome(mode, entry.ServerBindingHMAC, cfg.ServerBindingSHA256); outcome != "" {
		return outcome
	}
	if entry.FamilyRevision != credentialRequestFamilyRevision {
		return CredentialAckRevisionChanged
	}
	digest, ok := completeToolDigest(tool)
	if !ok || !strings.EqualFold(entry.ToolSHA256, digest) {
		return CredentialAckToolChanged
	}
	if !att.Attributable {
		return CredentialAckUnattributable
	}
	want := make([]string, 0, len(entry.Occurrences))
	for _, o := range entry.Occurrences {
		want = append(want, ackOccurrenceKey(o.Field, o.Pattern, o.Ordinal, o.Start, o.End, o.MatchSHA256))
	}
	got := make([]string, 0, len(att.Occurrences))
	for _, o := range att.Occurrences {
		got = append(got, ackOccurrenceKey(o.Pointer, o.Pattern, o.Ordinal, o.Start, o.End, o.MatchSHA256))
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(want, got) {
		return CredentialAckOccurrencesChanged
	}
	for _, o := range entry.Occurrences {
		text, ok := toolFieldText(tool, o.Field)
		if !ok {
			return CredentialAckFieldChanged
		}
		sum := sha256.Sum256([]byte(text))
		if !strings.EqualFold(o.FieldTextSHA256, hex.EncodeToString(sum[:])) {
			return CredentialAckFieldChanged
		}
	}
	return CredentialAckAcknowledged
}

// CredentialAckRefused reports whether a configured acknowledgment exists for
// some tool but did not apply. The response must then be refused whatever
// mcp_tool_scanning.action says.
func (r ToolScanResult) CredentialAckRefused() bool {
	for _, m := range r.Matches {
		if m.CredentialAck != "" && m.CredentialAck != CredentialAckAcknowledged {
			return true
		}
	}
	return false
}

// CredentialAckApplied reports whether an acknowledgment lifted a finding in
// this response. Such a response is not evidence of clean behavior and must
// not earn adaptive-enforcement credit.
func (r ToolScanResult) CredentialAckApplied() bool {
	for _, o := range r.Observations {
		if o.CredentialAck == CredentialAckAcknowledged {
			return true
		}
	}
	return false
}

// CredentialAckCandidate is the acknowledgment an operator would add, after
// reviewing the tool, to accept its current Credential Request Directive
// occurrences. It is offered only when every occurrence is attributable and
// the configured server name and binding are known. It carries digests and
// field pointers, never field text. Owner, reason and expiry are left for the
// operator to supply. The binding is the keyed form only: the exact
// transport digest is never exported.
type CredentialAckCandidate struct {
	Server            string                    `json:"server"`
	ServerBindingMode string                    `json:"server_binding_mode,omitempty"`
	ServerBindingHMAC string                    `json:"server_binding_hmac"`
	Tool              string                    `json:"tool"`
	Finding           string                    `json:"finding"`
	FamilyRevision    int                       `json:"family_revision"`
	ToolSHA256        string                    `json:"tool_sha256"`
	Occurrences       []CredentialAckOccurrence `json:"occurrences"`

	// scope describes how widely the entry applies. It is shown to the
	// operator and is not part of the entry.
	scope string
}

// CredentialAckOccurrence is one occurrence in a candidate.
type CredentialAckOccurrence struct {
	Field           string `json:"field"`
	FieldTextSHA256 string `json:"field_text_sha256"`
	Pattern         int    `json:"pattern"`
	Ordinal         int    `json:"ordinal"`
	Start           int    `json:"start"`
	End             int    `json:"end"`
	MatchSHA256     string `json:"match_sha256"`
}

// credentialAckCandidate returns the candidate, or nil and the reason an
// entry cannot represent this tool. A tool with no candidate still enforces.
func credentialAckCandidate(cfg *ToolScanConfig, tool ToolDef, att credentialRequestAttribution) (*CredentialAckCandidate, string) {
	c := buildCredentialAckCandidate(cfg, tool, att)
	if c == nil {
		return nil, ""
	}
	// The real configuration validator is the oracle: an entry it would
	// refuse (too many occurrences, an unusable name) is never offered.
	probe := c.entry()
	probe.Owner, probe.Reason = "operator", "reviewed"
	probe.Expires = cfg.now().Add(24 * time.Hour).Format(time.RFC3339)
	if err := config.ValidateMCPAcknowledgedFinding(probe, cfg.now()); err != nil {
		return nil, err.Error()
	}
	return c, ""
}

// Reasons a Credential Request Directive found only with separators read as
// spaces offers no candidate.
const (
	credentialAckSpacedUnattributable = "the finding matches only with line breaks and separators read as spaces, and no single tool field holds it"
	credentialAckSpacedUnavailable    = "the finding matches only with line breaks and separators read as spaces, and no candidate can be built for this tool"
)

// requestAckCandidate is credentialAckCandidate for the finding pre raised.
// A finding that only the spaced view raised always carries either a
// candidate or a reason, so the operator learns why none is offered.
func requestAckCandidate(cfg *ToolScanConfig, tool ToolDef, pre toolPrescan, att credentialRequestAttribution) (*CredentialAckCandidate, string) {
	c, reason := credentialAckCandidate(cfg, tool, att)
	if c != nil || reason != "" || !pre.credentialRequestSpacedOnly() {
		return c, reason
	}
	if !att.Attributable {
		return nil, credentialAckSpacedUnattributable
	}
	return nil, credentialAckSpacedUnavailable
}

// entry converts the candidate to a configuration entry without the fields
// only an operator can supply.
func (c *CredentialAckCandidate) entry() config.MCPAcknowledgedFinding {
	e := config.MCPAcknowledgedFinding{
		Server: c.Server, ServerBindingMode: c.ServerBindingMode, ServerBindingHMAC: c.ServerBindingHMAC, Tool: c.Tool, Finding: c.Finding,
		FamilyRevision: c.FamilyRevision, ToolSHA256: c.ToolSHA256,
	}
	for _, o := range c.Occurrences {
		e.Occurrences = append(e.Occurrences, config.MCPAckOccurrence{
			Field: o.Field, FieldTextSHA256: o.FieldTextSHA256, Pattern: o.Pattern, Ordinal: o.Ordinal,
			Start: o.Start, End: o.End, MatchSHA256: o.MatchSHA256,
		})
	}
	return e
}

func buildCredentialAckCandidate(cfg *ToolScanConfig, tool ToolDef, att credentialRequestAttribution) *CredentialAckCandidate {
	if cfg == nil || cfg.ServerName == "" || !att.Attributable || len(att.Occurrences) == 0 {
		return nil
	}
	mode := cfg.launchBindingMode()
	binding := cfg.CredentialAcks.keyedBinding(mode, cfg.ServerBindingSHA256)
	if binding == "" {
		return nil
	}
	digest, ok := completeToolDigest(tool)
	if !ok {
		return nil
	}
	c := &CredentialAckCandidate{
		Server:            cfg.ServerName,
		ServerBindingHMAC: binding,
		Tool:              tool.Name,
		Finding:           config.MCPAckFindingRequestDirective,
		FamilyRevision:    credentialRequestFamilyRevision,
		ToolSHA256:        digest,
	}
	if mode == config.MCPAckBindingModeVerifiedLocalSession {
		c.ServerBindingMode = mode
		c.scope = fmt.Sprintf("every session of verified local service %s (revision %s)", cfg.ServerName, shortRevision(cfg.ServerRevision))
	}
	for _, o := range att.Occurrences {
		text, ok := toolFieldText(tool, o.Pointer)
		if !ok {
			return nil
		}
		sum := sha256.Sum256([]byte(text))
		c.Occurrences = append(c.Occurrences, CredentialAckOccurrence{
			Field: o.Pointer, FieldTextSHA256: hex.EncodeToString(sum[:]),
			Pattern: o.Pattern, Ordinal: o.Ordinal, Start: o.Start, End: o.End, MatchSHA256: o.MatchSHA256,
		})
	}
	return c
}

// logCredentialAckCandidate prints the acknowledgment entry an operator could
// add once they have reviewed the tool. It never prints field text.
func logCredentialAckCandidate(logW io.Writer, lineNum int, m ToolScanMatch) {
	if m.CredentialAckCandidate == nil {
		if m.CredentialAckUnsupported != "" {
			// Neutral on purpose: whether the list is refused depends on the
			// action and on any configured entry, decided elsewhere.
			_, _ = fmt.Fprintf(logW, "pipelock: line %d: tool %q: no acknowledgment candidate available (%s)\n",
				lineNum, m.ToolName, m.CredentialAckUnsupported)
		}
		return
	}
	enc, err := json.Marshal(m.CredentialAckCandidate)
	if err != nil {
		return
	}
	scope := ""
	if m.CredentialAckCandidate.scope != "" {
		scope = " scope: " + m.CredentialAckCandidate.scope + "."
	}
	_, _ = fmt.Fprintf(logW, "pipelock: line %d: tool %q: after reviewing it, this entry (plus owner, reason and expires) acknowledges its current %s occurrences under mcp_tool_scanning.acknowledged_findings:%s %s\n",
		lineNum, m.ToolName, m.CredentialAckCandidate.Finding, scope, enc)
}

// shortRevision is the first 12 characters of an identity revision, enough to
// tell revisions apart in a log line.
func shortRevision(rev string) string {
	const n = 12
	if len(rev) > n {
		return rev[:n]
	}
	return rev
}

// credentialAckHasOtherFindings reports whether m carries any finding besides
// the Credential Request Directive, which an acknowledgment cannot lift.
func credentialAckHasOtherFindings(m ToolScanMatch) bool {
	if len(m.Injection) > 0 || m.DriftDetected {
		return true
	}
	for _, f := range m.ToolPoison {
		if f != handoverRequestFinding {
			return true
		}
	}
	return false
}

// credentialAckOutcome returns the outcome of the configured entry for tool,
// if there is one. It evaluates the entry against pre, the one traversal
// whose findings the scanner then enforces or lifts. An entry whose finding
// is absent, including a tool with no scanner text at all, never applies: it
// describes a definition the tool no longer has.
func credentialAckOutcome(cfg *ToolScanConfig, tool ToolDef, pre toolPrescan, now time.Time) (string, bool) {
	entry, ok := findCredentialAck(cfg, tool.Name)
	if !ok {
		return "", false
	}
	att := credentialRequestAttribution{Attributable: true}
	hasRequest := false
	if pre.text != "" {
		hasRequest = pre.hasCredentialRequest()
		att = pre.credentialRequestAttribution()
	}
	outcome := evaluateCredentialAck(entry, cfg, tool, att, now)
	if outcome == CredentialAckAcknowledged && !hasRequest {
		// Unreachable while entries must list at least one occurrence;
		// refuse rather than accept a vacuous acknowledgment.
		outcome = CredentialAckOccurrencesChanged
	}
	return outcome, true
}
