// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/media"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/shield"
	"golang.org/x/net/html/charset"
)

const issuerQueryReceiptExtensionKey = "entropy_issuer_query_allow"

const issuerQueryReplayReceiptKey = "entropy_issuer_query_replay_allow"

// issuerJoinedViewReceiptKey labels a DLP joined-view allowance, which is not
// a query entropy decision.
const issuerJoinedViewReceiptKey = "dlp_issuer_joined_view_allow"

// issuerQueryKind identifies the evidence behind an allowance receipt.
type issuerQueryKind string

const (
	// issuerQueryObserved: the host in the URL served the value itself.
	issuerQueryObserved issuerQueryKind = "observed_issuer"
	// issuerQueryOAuthRedirect: an OAuth authorization server redirected to a
	// redirect_uri on another host that the same session had declared to it.
	issuerQueryOAuthRedirect issuerQueryKind = "declared_oauth_redirect"
	// issuerQueryJoinedView: the request's exact URL was served by its own
	// origin, so DLP views that only join its query values were skipped.
	issuerQueryJoinedView issuerQueryKind = "issued_joined_view"
	// issuerQueryReplay: an earlier request carrying this exact raw query
	// received a response from the same origin.
	issuerQueryReplay issuerQueryKind = "exact_query_replay"
)

// issuerQueryMaxRedirects bounds the OAuth redirect_uri declarations kept per
// session. A session runs few authorization flows at once; evicting an old
// declaration only returns that flow's callback to the ordinary entropy gate.
const issuerQueryMaxRedirects = 64

type issuerQueryEntry struct {
	digest [32]byte
	kind   issuerQueryKind
}

// issuerIDLedger is the process-lifetime negative ID history: what each
// caller sent to each destination, every freeze, and the capacity latches.
// One ledger, its key and its lock are shared by every positive evidence
// generation in the process, so a reload that discards positive evidence
// cannot forget what callers sent, and a sender holding a replaced store
// still writes here. Only a restart starts a new ledger.
type issuerIDLedger struct {
	mu       sync.Mutex
	key      [32]byte
	disabled bool
	history  map[string]*issuerIDCaller
	// Callers and destination tombstones are never evicted. Once admission
	// refuses a bucket, the latch prevents missing sends from looking fresh.
	idDestinations    int
	idAdmissionClosed bool
	sentEntries       int
	observeIDBlock    func(scope string, log bool)
	// bodyDecodeLimit bounds the decoded size of a compressed request body
	// recorded as sent. Nil uses the default request-body limit.
	bodyDecodeLimit    func() int
	idBlockReported    bool
	idCapacityReported bool
}

// issuerQueryStore is one generation of positive issuer evidence. Its maps
// are replaced when a prerequisite is disabled; the embedded ledger is not.
// All fields are protected by the ledger's shared mu.
type issuerQueryStore struct {
	*issuerIDLedger
	// retired marks a generation replaced by a disabling reload. A retired
	// store grants nothing and contributes no server-first provenance; a
	// sender that still holds it records only negative history.
	retired  bool
	sessions map[string][]issuerQueryEntry
	// redirects holds keyed digests of (authorization server origin,
	// redirect_uri origin and path) pairs declared by the session.
	redirects map[string][][32]byte
	// paths holds keyed digests of the URL paths a response served from its
	// own origin linked to. They live apart from values so a page that links
	// to hundreds of assets cannot push a paging token out of its list.
	paths map[string][][32]byte
	// urls holds keyed digests of whole URLs a response served from its own
	// origin: scheme, host, port, escaped path and the exact raw query. Only an
	// exact match relieves the DLP views that join query values, so values the
	// origin served in separate links cannot be recombined by the agent.
	urls map[string][][32]byte
	// resources holds keyed digests of exact resource paths on another origin
	// that a root HTML or CSS response declared (issuer_resource.go).
	// derivedPaths holds same-origin paths named by a response that was itself
	// reached through such a declaration, so a same-origin hop cannot turn a
	// cross-origin permission into a fresh root.
	resources    map[string][][32]byte
	derivedPaths map[string][][32]byte
	// ownFiles holds files a root page declared on its own origin after its
	// link budget ran out (lateSameOriginFiles). They get a declared resource's
	// narrow relief, but they aren't a grant from another origin, so
	// resourceDerived never reads them.
	ownFiles map[string][][32]byte
	// documents holds keyed digests of the origins that served the session an
	// HTML document. A request's page-origin value is accepted only for an
	// origin in this list, so a header the agent wrote cannot name one.
	documents map[string][][32]byte
	// locations holds keyed digests of redirect targets a delegated source
	// route issued to the session (issued_redirect_delegation.go).
	locations map[string][]issuedLocationEntry
	// deliveries coordinates only matching follow-ups while headers are being
	// flushed. It never grants authority and does not evict delivered evidence.
	deliveries map[string]*issuedRedirectDeliverySet
	// Resource body notifications have their own equally bounded pool, so a
	// slow body cannot consume the capacity needed to deliver redirect headers.
	// Both pools contain only notifications, never positive authority.
	resourceDeliveries map[string]*issuedRedirectDeliverySet
	// ids retains exact origin-bound proofs independently of learning history.
	// Each entry points to its permanent destination bucket so cache pressure
	// cannot evict a frozen destination's irreplaceable proofs.
	ids map[string]*issuerIDCache
	// numericLedger is the separate process-lifetime sent-history ledger for
	// 8-14 digit numeric tokens, carried across positive generations with its
	// own lock and budgets so numeric traffic never freezes server_issued_id.
	numericLedger  *issuerNumericLedger
	numericRetired bool
	numericIDs     map[string]*issuerNumericCache
	used           map[string]time.Time
}

func newIssuerQueryStore() *issuerQueryStore {
	return newIssuerQueryStoreWithReader(rand.Reader)
}

// newIssuerQueryStoreWithReader starts a new ledger with its first positive
// generation. A key read failure disables the ledger and every generation of
// it, so no allowance can exist until restart.
func newIssuerQueryStoreWithReader(reader io.Reader) *issuerQueryStore {
	ledger := &issuerIDLedger{history: make(map[string]*issuerIDCaller)}
	if _, err := io.ReadFull(reader, ledger.key[:]); err != nil {
		ledger.disabled = true
	}
	numericLedger := newIssuerNumericLedger(reader)
	if ledger.disabled {
		numericLedger.disabled = true
	}
	return newIssuerQueryGeneration(ledger, numericLedger)
}

func newIssuerQueryGeneration(ledger *issuerIDLedger, numericLedger *issuerNumericLedger) *issuerQueryStore {
	return &issuerQueryStore{
		issuerIDLedger: ledger,
		numericLedger:  numericLedger,
		sessions:       make(map[string][]issuerQueryEntry),
		redirects:      make(map[string][][32]byte),
		paths:          make(map[string][][32]byte),
		urls:           make(map[string][][32]byte),
		resources:      make(map[string][][32]byte),
		derivedPaths:   make(map[string][][32]byte),
		ownFiles:       make(map[string][][32]byte),
		documents:      make(map[string][][32]byte),
		locations:      make(map[string][]issuedLocationEntry),
		ids:            make(map[string]*issuerIDCache),
		numericIDs:     make(map[string]*issuerNumericCache),
		used:           make(map[string]time.Time),
	}
}

// nextGeneration retires s and returns an empty positive generation over the
// same ledger. Retiring under the shared lock orders it against every record
// and mint already in progress on s.
func (s *issuerQueryStore) nextGeneration() *issuerQueryStore {
	next := newIssuerQueryGeneration(s.issuerIDLedger, s.numericLedger)
	s.mu.Lock()
	s.retired = true
	s.mu.Unlock()
	if s.numericLedger != nil {
		s.numericLedger.mu.Lock()
		s.numericRetired = true
		s.numericLedger.mu.Unlock()
	}
	return next
}

func (ic *InterceptContext) issuerQueryStore() *issuerQueryStore {
	if ic == nil || !ic.stateTrusted() {
		return nil
	}
	return ic.issuerEvidenceRuntimeStore()
}

// issuerServerIDStore admits only the request's resolved trusted grade.
// stateIdentity's default projection is for detection state: a caller-supplied
// header must not turn an untrusted grade into learned-ID authority.

func (ic *InterceptContext) issuerServerIDStore() *issuerQueryStore {
	if ic == nil || !ic.ActorAuth.TrustedForIdentity() {
		return nil
	}
	return ic.issuerEvidenceRuntimeStore()
}

func (ic *InterceptContext) issuerEvidenceRuntimeStore() *issuerQueryStore {
	if ic == nil || ic.Proxy == nil || !issuerCookieEnabled(ic.Config) {
		return nil
	}
	runtime := ic.currentIssuerRuntime()
	if runtime == nil {
		return nil
	}
	return runtime.query
}

// digest binds the scheme as well as host, port and path. The origin check
// already admits only https, so the scheme field is defense in depth against
// that check ever widening.
func (s *issuerQueryStore) digest(scheme, host, port, path, name, value string) [32]byte {
	return s.digestFields(scheme, host, port, path, name, value)
}

func (s *issuerQueryStore) digestFields(fields ...string) [32]byte {
	return issuerDigestFields(hmac.New(sha256.New, s.key[:]), fields...)
}

// issuerDigestFields resets a caller-owned MAC for each tuple. A request can
// reuse its own MAC without sharing mutable hash state with another request.
func issuerDigestFields(mac hash.Hash, fields ...string) [32]byte {
	// Each field is written as its byte length then its raw bytes, so the
	// tuple is unambiguous and byte-exact: no field boundary can be forged,
	// and invalid UTF-8 is hashed as-is rather than normalized.
	mac.Reset()
	var size [8]byte
	for _, field := range fields {
		binary.BigEndian.PutUint64(size[:], uint64(len(field)))
		_, _ = mac.Write(size[:])
		_, _ = mac.Write([]byte(field))
	}
	var out [32]byte
	_ = mac.Sum(out[:0])
	return out
}

func issuerQueryPath(target *url.URL) string {
	if path := target.EscapedPath(); path != "" {
		return path
	}
	return "/"
}

// admitSessionLocked makes room for a session that holds no evidence yet by
// evicting the least recently used session, across values and declarations.
func (s *issuerQueryStore) admitSessionLocked(session string) {
	if _, exists := s.used[session]; exists || len(s.used) < issuerCookieMaxSessions {
		return
	}
	var oldest string
	for id, used := range s.used {
		if oldest == "" || used.Before(s.used[oldest]) {
			oldest = id
		}
	}
	delete(s.sessions, oldest)
	delete(s.redirects, oldest)
	delete(s.paths, oldest)
	delete(s.urls, oldest)
	delete(s.resources, oldest)
	delete(s.derivedPaths, oldest)
	delete(s.ownFiles, oldest)
	delete(s.documents, oldest)
	delete(s.locations, oldest)
	// ID history has its own bounded admission and must outlive query LRU
	// eviction. Losing query evidence cannot erase reflection history or
	// revoke another caller's IDs.
	delete(s.used, oldest)
}

func (s *issuerQueryStore) remember(session string, target *url.URL, name, value string, now time.Time) {
	s.rememberKind(session, target, name, value, issuerQueryObserved, now)
}

func (s *issuerQueryStore) rememberKind(session string, target *url.URL, name, value string, kind issuerQueryKind, now time.Time) {
	if s == nil || s.disabled || session == "" || len(name)+len(value) > issuerCookieMaxPairBytes {
		return
	}
	host, port, ok := issuerCookieOrigin(target)
	if !ok {
		return
	}
	digest := s.digest(strings.ToLower(target.Scheme), host, port, issuerQueryPath(target), name, value)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.admitSessionLocked(session)
	entries := s.sessions[session]
	for _, entry := range entries {
		if hmac.Equal(entry.digest[:], digest[:]) {
			s.used[session] = now
			return
		}
	}
	if len(entries) >= issuerCookieMaxEntries {
		entries = entries[1:]
	}
	s.sessions[session] = append(entries, issuerQueryEntry{digest: digest, kind: kind})
	s.used[session] = now
}

func (s *issuerQueryStore) allows(session string, target *url.URL, name, value string) bool {
	_, ok := s.match(session, target, name, value)
	return ok
}

// match reports whether the session was issued this exact value for this
// target, and by which rule.
func (s *issuerQueryStore) match(session string, target *url.URL, name, value string) (issuerQueryKind, bool) {
	if s == nil || s.disabled || session == "" || len(name)+len(value) > issuerCookieMaxPairBytes {
		return "", false
	}
	host, port, ok := issuerCookieOrigin(target)
	if !ok {
		return "", false
	}
	digest := s.digest(strings.ToLower(target.Scheme), host, port, issuerQueryPath(target), name, value)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, entry := range s.sessions[session] {
		if hmac.Equal(entry.digest[:], digest[:]) {
			s.used[session] = time.Now()
			return entry.kind, true
		}
	}
	return "", false
}

// urlDigest binds one whole URL to the origin that served it: scheme,
// canonical host, effective port, escaped path and the raw query exactly as
// written. Reordering, re-encoding, adding or duplicating a pair changes it.
func (s *issuerQueryStore) urlDigest(target *url.URL) ([32]byte, bool) {
	_, port, ok := issuerCookieOrigin(target)
	if !ok || target.RawQuery == "" {
		return [32]byte{}, false
	}
	path := issuerQueryPath(target)
	if len(path)+len(target.RawQuery) > issuerCookieMaxPairBytes {
		return [32]byte{}, false
	}
	// A trailing dot can name the same DNS destination, but is significant
	// to the URL origin and to the intercepted HTTP authority.
	host := strings.ToLower(target.Hostname())
	return s.digestFields("issued_url", target.Scheme, host, port, path, target.RawQuery), true
}

// rememberURL records that target's origin served exactly target.
func (s *issuerQueryStore) rememberURL(session string, target *url.URL, now time.Time) {
	if s == nil || s.disabled || session == "" {
		return
	}
	digest, ok := s.urlDigest(target)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.admitSessionLocked(session)
	issued := s.urls[session]
	for _, existing := range issued {
		if hmac.Equal(existing[:], digest[:]) {
			s.used[session] = now
			return
		}
	}
	if len(issued) >= issuerCookieMaxEntries {
		issued = issued[1:]
	}
	s.urls[session] = append(issued, digest)
	s.used[session] = now
}

// urlIssued reports whether the session was served exactly target by
// target's own origin.
func (s *issuerQueryStore) urlIssued(session string, target *url.URL) bool {
	if s == nil || s.disabled || session == "" {
		return false
	}
	digest, ok := s.urlDigest(target)
	if !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retired {
		return false
	}
	for _, existing := range s.urls[session] {
		if hmac.Equal(existing[:], digest[:]) {
			s.used[session] = time.Now()
			return true
		}
	}
	return false
}

// pathDigest binds one escaped URL path to the scheme, host and port that
// served the link. The leading tag keeps it apart from a value digest.
func (s *issuerQueryStore) pathDigest(target *url.URL) ([32]byte, bool) {
	host, port, ok := issuerCookieOrigin(target)
	if !ok {
		return [32]byte{}, false
	}
	path := issuerQueryPath(target)
	if len(path) > issuerCookieMaxPairBytes {
		return [32]byte{}, false
	}
	return s.digestFields("url_path", strings.ToLower(target.Scheme), host, port, path), true
}

// rememberPath records that the origin in target linked to target's exact
// path, so a later request for that same path on that same origin is a link the
// origin issued rather than a path the agent composed.
func (s *issuerQueryStore) rememberPath(session string, target *url.URL, now time.Time) {
	if s == nil || s.disabled || session == "" {
		return
	}
	digest, ok := s.pathDigest(target)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.admitSessionLocked(session)
	issued := s.paths[session]
	for _, existing := range issued {
		if hmac.Equal(existing[:], digest[:]) {
			s.used[session] = now
			return
		}
	}
	if len(issued) >= issuerCookieMaxEntries {
		issued = issued[1:]
	}
	s.paths[session] = append(issued, digest)
	s.used[session] = now
}

// pathIssued reports whether the session saw the origin in target link to
// target's exact path.
func (s *issuerQueryStore) pathIssued(session string, target *url.URL) bool {
	if s == nil || s.disabled || session == "" {
		return false
	}
	digest, ok := s.pathDigest(target)
	if !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.paths[session] {
		if hmac.Equal(existing[:], digest[:]) {
			s.used[session] = time.Now()
			return true
		}
	}
	return false
}

// documentDigest binds one origin. The leading tag keeps it apart from the
// other digests.
func (s *issuerQueryStore) documentDigest(origin *url.URL) ([32]byte, bool) {
	host, port, ok := issuerCookieOrigin(origin)
	if !ok {
		return [32]byte{}, false
	}
	return s.digestFields("html_document_origin", strings.ToLower(origin.Scheme), host, port), true
}

// rememberDocument records that the session received an HTML document from the
// origin of target.
func (s *issuerQueryStore) rememberDocument(session string, target *url.URL, now time.Time) {
	if s == nil || s.disabled || session == "" {
		return
	}
	digest, ok := s.documentDigest(target)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.admitSessionLocked(session)
	served := s.documents[session]
	for _, existing := range served {
		if hmac.Equal(existing[:], digest[:]) {
			s.used[session] = now
			return
		}
	}
	if len(served) >= issuerCookieMaxEntries {
		served = served[1:]
	}
	s.documents[session] = append(served, digest)
	s.used[session] = now
}

// documentServed reports whether the session received an HTML document from
// the origin of target.
func (s *issuerQueryStore) documentServed(session string, target *url.URL) bool {
	if s == nil || s.disabled || session == "" {
		return false
	}
	digest, ok := s.documentDigest(target)
	if !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.documents[session] {
		if hmac.Equal(existing[:], digest[:]) {
			s.used[session] = time.Now()
			return true
		}
	}
	return false
}

// redirectDigest binds an authorization server origin to one redirect_uri
// origin and path. The leading tag and the field count keep it apart from a
// value digest.
func (s *issuerQueryStore) redirectDigest(server, redirect *url.URL) ([32]byte, bool) {
	serverHost, serverPort, ok := issuerCookieOrigin(server)
	if !ok {
		return [32]byte{}, false
	}
	redirectHost, redirectPort, ok := issuerCookieOrigin(redirect)
	if !ok {
		return [32]byte{}, false
	}
	return s.digestFields("oauth_redirect_uri",
		strings.ToLower(server.Scheme), serverHost, serverPort,
		strings.ToLower(redirect.Scheme), redirectHost, redirectPort, issuerQueryPath(redirect)), true
}

// declareRedirect records that the session asked the authorization server at
// server's origin to return to redirect.
func (s *issuerQueryStore) declareRedirect(session string, server, redirect *url.URL, now time.Time) {
	if s == nil || s.disabled || session == "" {
		return
	}
	digest, ok := s.redirectDigest(server, redirect)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.admitSessionLocked(session)
	declared := s.redirects[session]
	for _, existing := range declared {
		if hmac.Equal(existing[:], digest[:]) {
			s.used[session] = now
			return
		}
	}
	if len(declared) >= issuerQueryMaxRedirects {
		declared = declared[1:]
	}
	s.redirects[session] = append(declared, digest)
	s.used[session] = now
}

// redirectDeclared reports whether the session declared redirect to the
// authorization server at server's origin.
func (s *issuerQueryStore) redirectDeclared(session string, server, redirect *url.URL) bool {
	if s == nil || s.disabled || session == "" {
		return false
	}
	digest, ok := s.redirectDigest(server, redirect)
	if !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.redirects[session] {
		if hmac.Equal(existing[:], digest[:]) {
			return true
		}
	}
	return false
}

// oauthCrossHostPermitted applies oauthCrossHostAllowed to both the request's
// configuration and the one the live issuer runtime was built from. A CONNECT
// captures them separately, so a reload between the two can pair an old
// permissive configuration with a newer runtime; either one blocking wins.
func (ic *InterceptContext) oauthCrossHostPermitted() bool {
	if ic == nil || !oauthCrossHostAllowed(ic.Config) {
		return false
	}
	if ic.Proxy != nil {
		if runtime := ic.Proxy.issuerCookieRuntime.Load(); runtime != nil && !oauthCrossHostAllowed(runtime.cfg) {
			return false
		}
	}
	return true
}

// oauthCrossHostAllowed reports whether cross-host OAuth issuance may run.
// A server that echoes request-body data into a redirect can carry that data
// to another host in a URL. While request-body content entropy only warns,
// the agent could send the same data straight to that host, so the hop adds
// nothing. When the operator blocks body content entropy, the hop would be the
// way around that block, so cross-host values keep the ordinary URL gate.
func oauthCrossHostAllowed(cfg *config.Config) bool {
	return cfg != nil && cfg.RequestBodyScanning.ContentEntropyAction != config.ActionBlock
}

// The query parameters a cross-host OAuth hop may carry past the entropy gate.
// Any other parameter on the same redirect keeps the ordinary gate, so a
// server cannot ride a qualifying redirect to exempt an arbitrary value.
var (
	// The authorization response (RFC 6749 section 4.1.2) and the issuer
	// identifier that accompanies it (RFC 9207).
	oauthCallbackParams = map[string]bool{"code": true, "state": true, "iss": true}
	// The client-generated values of an authorization request (RFC 6749
	// section 4.1.1, OpenID Connect Core section 3.1.2.1). code_challenge has
	// its own shape-based relief and client_id is not a generated value.
	oauthAuthorizeParams = map[string]bool{"state": true, "nonce": true}
)

// oauthCrossHostHop reports whether a redirect from one origin to another is
// an OAuth authorization-code hop whose values the redirecting server issued,
// and returns the query parameters that hop may carry:
//   - the client sending the browser to an authorization server, when the
//     authorization request's redirect_uri is on the client's own origin, so
//     the client issued the values and asked for the code to come back to it;
//   - the authorization server returning to the exact redirect_uri origin and
//     path that this session declared to that server.
func oauthCrossHostHop(store *issuerQueryStore, session string, from, to *url.URL) (map[string]bool, bool) {
	if store.redirectDeclared(session, from, to) {
		return oauthCallbackParams, true
	}
	redirect, ok := oauthRedirectDeclaration(to)
	if !ok {
		return nil, false
	}
	fromHost, fromPort, fromOK := issuerCookieOrigin(from)
	redirectHost, redirectPort, redirectOK := issuerCookieOrigin(redirect)
	if fromOK && redirectOK && fromHost == redirectHost && fromPort == redirectPort {
		return oauthAuthorizeParams, true
	}
	return nil, false
}

// oauthRedirectDeclaration returns the redirect_uri of an OAuth authorization
// request carried in a URL query (RFC 6749 section 4.1.1): a response_type
// that includes "code", a client_id and an absolute redirect_uri, each exactly
// once, as section 3.1 requires. The redirect_uri must be https with no
// userinfo and no fragment (section 3.1.2).
func oauthRedirectDeclaration(request *url.URL) (*url.URL, bool) {
	if request == nil || request.RawQuery == "" {
		return nil, false
	}
	// ParseQuery refuses a ";" separator, so an ambiguous query declares
	// nothing.
	query, err := url.ParseQuery(request.RawQuery)
	if err != nil {
		return nil, false
	}
	responseType, clientID, redirectURI := query["response_type"], query["client_id"], query["redirect_uri"]
	if len(responseType) != 1 || len(clientID) != 1 || clientID[0] == "" || len(redirectURI) != 1 {
		return nil, false
	}
	// response_type is a space-delimited list (RFC 6749 section 3.1.1), so a
	// hybrid "code id_token" request also returns a code.
	hasCode := false
	for _, token := range strings.Split(responseType[0], " ") {
		if token == "code" {
			hasCode = true
		}
	}
	if !hasCode {
		return nil, false
	}
	redirect, err := url.Parse(redirectURI[0])
	if err != nil || !redirect.IsAbs() || redirect.Fragment != "" || strings.Contains(redirectURI[0], "#") {
		return nil, false
	}
	if _, _, ok := issuerCookieOrigin(redirect); !ok {
		return nil, false
	}
	return redirect, true
}

// issuerQueryMaxDepth bounds JSON nesting walked for issued links; the
// earlier tree walk stopped at the same depth.
const issuerQueryMaxDepth = 33

// recordDeliveredIssuerQuery records a delivered response with no proof about
// its exchange: it keeps same-origin knowledge and can never name a resource on
// another origin.
func recordDeliveredIssuerQuery(ic *InterceptContext, response *http.Response, body []byte, delivered bool) {
	recordDeliveredIssuerQueryProof(ic, response, body, delivered, issuerDeliveryProof{})
}

func recordDeliveredIssuerQueryProof(ic *InterceptContext, response *http.Response, body []byte, delivered bool, proof issuerDeliveryProof) {
	if !delivered || ic == nil || response == nil || response.Request == nil || response.Request.URL == nil {
		return
	}
	store := ic.issuerQueryStore()
	idStore := ic.issuerServerIDStore()
	if store == nil && idStore == nil {
		return
	}
	issuerHost, issuerPort, ok := issuerCookieOrigin(response.Request.URL)
	if !ok {
		return
	}
	session := sessionKeyFor(ic.Config, ic.Agent, ic.ClientIP, ic.ActorAuth)
	// An OAuth authorization request names where the code must go. Record the
	// declaration only once the request was allowed and its response
	// delivered, which is the only way this function is reached.
	if redirect, declared := oauthRedirectDeclaration(response.Request.URL); declared && store != nil && !proof.derived {
		store.declareRedirect(session, response.Request.URL, redirect, time.Now())
	}
	remaining := issuerCookieMaxSetCookies
	// Path evidence has its own budget so a listing with many same-origin
	// paths cannot exhaust the one that records query values (a paging token
	// that follows them).
	pathRemaining := issuerCookieMaxSetCookies
	// Whole-URL evidence has its own budget for the same reason.
	urlRemaining := issuerCookieMaxSetCookies
	idRemaining := issuerServerIDMaxPerResponse
	// resourceRemaining bounds the resources on another origin that one
	// response may declare. It is a budget of its own for the same reason as the
	// path one, and drawn from the same constant: no new number. Only a root
	// response from a fully enforced, clean exchange may declare them; a
	// derived one never does, so a grant cannot be passed to a third origin.
	resourceRemaining := issuerCookieMaxSetCookies
	mintResources := proof.cleanEnforced && !proof.derived
	mintNumericIDs := idStore != nil && proof.cleanEnforced && !proof.derived
	// base is what a relative reference resolves against: the response URL,
	// or an HTML document's own <base href> when it names the same origin.
	base := response.Request.URL
	// observe records the URL a response carried. linkAttr marks a value the
	// document itself declares to be a URL (an HTML link attribute), so a
	// bare relative reference is a link. A JSON string is only a link when it
	// has a scheme or starts with a single slash; otherwise any word the
	// server returned would resolve to a path it never issued.
	observe := func(value string, redirectHop, linkAttr bool) {
		if store == nil {
			return
		}
		candidate, err := url.Parse(value)
		if err != nil {
			return
		}
		pathIssued := issuerPathReference(value, candidate, linkAttr)
		if candidate.RawQuery == "" && !pathIssued {
			return
		}
		if !candidate.IsAbs() {
			// Resolve any relative reference ("/x?a", "x?a", "?a") against the
			// response URL; the origin check below then rejects anything that
			// resolved to another host, including a "//host" reference.
			candidate = base.ResolveReference(candidate)
		}
		host, port, valid := issuerCookieOrigin(candidate)
		if !valid {
			return
		}
		kind := issuerQueryObserved
		var allowed map[string]bool // nil: every parameter, for same-host values
		if host != issuerHost || port != issuerPort {
			// A value may cross to another host only on a redirect that is
			// one of the two OAuth authorization-code hops.
			if !redirectHop || !ic.oauthCrossHostPermitted() || candidate.RawQuery == "" {
				return
			}
			names, hop := oauthCrossHostHop(store, session, response.Request.URL, candidate)
			if !hop {
				return
			}
			kind = issuerQueryOAuthRedirect
			allowed = names
		} else if pathIssued && pathRemaining > 0 {
			// Only the origin's own link counts: a cross-host redirect above
			// returned before this point and issues no path.
			if proof.derived {
				store.rememberDerivedPath(session, candidate, time.Now())
			} else {
				store.rememberPath(session, candidate, time.Now())
			}
			pathRemaining--
		}
		// A resource and its descendants can issue exact paths on their own
		// origin, but no other kind of authority. Query values or object IDs
		// could otherwise authorize constructed URLs that lose this provenance.
		if proof.derived {
			return
		}
		// The whole served URL, for the joined DLP views. Only a same-origin
		// link qualifies: a cross-host OAuth hop issues named values, not a URL.
		if allowed == nil && candidate.RawQuery != "" && urlRemaining > 0 &&
			strings.EqualFold(candidate.Hostname(), response.Request.URL.Hostname()) {
			store.rememberURL(session, candidate, time.Now())
			urlRemaining--
		}
		for name, values := range candidate.Query() {
			if allowed != nil && !allowed[name] {
				continue
			}
			for _, queryValue := range values {
				if remaining == 0 {
					return
				}
				store.rememberKind(session, candidate, name, queryValue, kind, time.Now())
				remaining--
			}
		}
	}
	// observeResource records the exact path of a resource on ANOTHER https
	// origin that a typed producer (an HTML subresource element or a CSS url())
	// declared. Only the path is kept: the query a reference carries is never
	// recorded, so the destination's query still faces the full entropy gate.
	// The caller passes only typed references; a script literal, a link, a
	// form, a frame or a redirect never reaches this function.
	observeResource := func(value string) {
		if store == nil || !mintResources || resourceRemaining <= 0 {
			return
		}
		ref, err := url.Parse(value)
		if err != nil {
			return
		}
		if !ref.IsAbs() {
			ref = base.ResolveReference(ref)
		}
		host, port, valid := issuerCookieOrigin(ref)
		if !valid || (host == issuerHost && port == issuerPort) {
			return
		}
		if store.rememberResource(session, ref, time.Now()) {
			resourceRemaining--
		}
	}
	// RFC 9110 section 10.2.2 defines Location for 201 and 3xx responses.
	// The OCI Distribution Spec "Pushing blobs" flow also uses 202 and 204
	// Location headers to issue upload URLs for later chunks and resumption:
	// https://github.com/opencontainers/distribution-spec/blob/main/spec.md#pushing-blobs
	// Same-origin checks apply to every Location. Only redirects may use the
	// declared OAuth callback exception for another host.
	if location, redirect := issuerLocationReference(response); location != "" {
		observe(location, redirect, false)
	}
	if len(body) == 0 {
		return
	}
	mediaType := strings.ToLower(strings.TrimSpace(strings.Split(response.Header.Get("Content-Type"), ";")[0]))
	// Stylesheets and scripts can name further resources just as HTML does.
	// observe retains the existing same-origin knowledge boundary: this
	// never delegates to another origin or treats a computed URL as issued.
	if mediaType == "text/css" || media.IsJavaScriptMediaType(mediaType) {
		if store == nil || !asciiTransparentDocument(body, response.Header.Get("Content-Type")) {
			return
		}
		var references []string
		if mediaType == "text/css" {
			references = shield.CSSResourceURLs(string(body), pathRemaining,
				sameOriginReferenceFilter(response.Request.URL))
		} else {
			references = scriptURLReferences(body, pathRemaining)
		}
		for _, reference := range references {
			observe(reference, false, true)
		}
		if mediaType == "text/css" && mintResources {
			// Keep the existing same-origin observation above separate from
			// resource admission. Filter before the bounded lexer list fills;
			// placeholders and repeated or same-origin paths spend no slots.
			accept := crossOriginResourceFilter(response.Request.URL, base, true)
			for _, reference := range shield.CSSResourceURLs(string(body), resourceRemaining, accept) {
				observeResource(reference)
			}
		}
		return
	}
	if mediaType == "text/html" || mediaType == "application/xhtml+xml" {
		if store == nil && !mintNumericIDs {
			return
		}
		// The agent received a document from this origin, so a later request
		// may name it as the page it is embedded in.
		if store != nil && !proof.derived {
			store.rememberDocument(session, response.Request.URL, time.Now())
		}
		if mediaType == "application/xhtml+xml" || !asciiTransparentDocument(body, response.Header.Get("Content-Type")) {
			// Links and base are read with the HTML tokenizer from the raw
			// bytes as UTF-8. A browser parses XHTML as XML, and under an
			// encoding that does not keep ASCII markup as-is (UTF-16, or one
			// with shift states such as ISO-2022-JP) it may decode different
			// URLs, so such a document issues no link at all.
			return
		}
		if mintNumericIDs {
			idStore.mintNumericIDs(session, response.Request.URL, extractHTMLNumericIDs(body, issuerNumericIDMaxPerResponse))
		}
		if store == nil {
			return
		}
		resourceLimit := 0
		if mintResources {
			resourceLimit = resourceRemaining
		}
		linkLimit := remaining
		if mintResources {
			linkLimit = issuerCookieMaxSetCookies
		}
		links, resources, baseHref, baseKnown := htmlLinkScan(body, linkLimit, resourceLimit, response.Request.URL)
		docBase, usable := sameOriginBase(response.Request.URL, baseHref)
		// usableLink reports whether the browser's resolution of a reference
		// is known. A base Pipelock cannot honor, or cannot see, makes a
		// browser resolve relative references against it, so only an absolute
		// reference names the URL it will request.
		usableLink := func(link string) bool {
			if baseKnown && usable {
				return true
			}
			ref, err := url.Parse(link)
			return err == nil && ref.IsAbs()
		}
		// Location can spend query slots before the body. Keep that link
		// evidence budget, but count the page's links independently of it.
		for _, link := range links[:min(len(links), remaining)] {
			if !usableLink(link) {
				continue
			}
			base = docBase
			observe(link, false, true)
		}
		for _, resource := range resources {
			if !usableLink(resource) {
				continue
			}
			base = docBase
			observeResource(resource)
		}
		if mintResources {
			// Last, because this scores paths: a client can follow a link as
			// soon as the page arrives.
			late := proof.lateFiles
			if !proof.lateFilesSelected {
				location, _ := issuerLocationReference(response)
				late = lateSameOriginFiles(body, links, location, resourceLimit-len(resources), response.Request.URL, ic.Scanner.PathEntropyRefuses)
			}
			for _, file := range late {
				store.rememberOwnFile(session, file, time.Now())
			}
		}
		return
	}
	if mediaType != "application/json" && !strings.HasSuffix(mediaType, "+json") {
		return
	}
	var numericValues []string
	var numericSeen map[string]struct{}
	if mintNumericIDs {
		numericSeen = make(map[string]struct{})
	}
	addNumeric := func(run string) {
		if len(numericValues) >= issuerNumericIDMaxPerResponse {
			return
		}
		if _, dup := numericSeen[run]; dup {
			return
		}
		numericSeen[run] = struct{}{}
		numericValues = append(numericValues, run)
	}
	walkIssuerJSONValues(body, func(value string) bool {
		observe(value, false, false)
		if !proof.derived && idRemaining > 0 && issuerServerIDShaped(value) && issuerServerIDIntroducible(value) {
			idStore.mintServerID(session, response.Request.URL, value, time.Now())
			idRemaining--
		}
		if mintNumericIDs && len(numericValues) < issuerNumericIDMaxPerResponse {
			issuerNumericRuns(value, func(run string) bool {
				addNumeric(run)
				return len(numericValues) < issuerNumericIDMaxPerResponse
			})
		}
		return remaining > 0 || idRemaining > 0 || (mintNumericIDs && len(numericValues) < issuerNumericIDMaxPerResponse)
	}, func(num json.Number) bool {
		if mintNumericIDs && len(numericValues) < issuerNumericIDMaxPerResponse {
			raw := string(num)
			if isIssuedNumericValue(raw) {
				addNumeric(raw)
			}
		}
		return remaining > 0 || idRemaining > 0 || (mintNumericIDs && len(numericValues) < issuerNumericIDMaxPerResponse)
	})
	if mintNumericIDs && len(numericValues) > 0 {
		idStore.mintNumericIDs(session, response.Request.URL, numericValues)
	}
}

func issuerPathReference(value string, candidate *url.URL, linkAttr bool) bool {
	return linkAttr || candidate.IsAbs() ||
		(strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//"))
}

// issuerLocationReference is shared by delivered recording and pending path
// notification, keeping status eligibility identical for both.
func issuerLocationReference(response *http.Response) (string, bool) {
	redirect := response.StatusCode >= http.StatusMultipleChoices && response.StatusCode < http.StatusBadRequest
	if redirect || response.StatusCode == http.StatusCreated || response.StatusCode == http.StatusAccepted || response.StatusCode == http.StatusNoContent {
		return response.Header.Get("Location"), redirect
	}
	return "", false
}

// walkIssuerJSONStringValues visits only string values in a complete valid JSON body.
// Returning false stops the walk when the consumer's existing budget is spent.
func walkIssuerJSONStringValues(body []byte, visit func(string) bool) {
	walkIssuerJSONValues(body, visit, nil)
}

// walkIssuerJSONValues visits string and number values in a complete valid JSON
// body (skipping object keys). Returning false from either visitor stops early.
func walkIssuerJSONValues(body []byte, visitString func(string) bool, visitNumber func(json.Number) bool) {
	// Walk the JSON as a token stream rather than decoding it into generic
	// maps and slices, which would cost several times the body size on every
	// intercepted JSON response. json.Valid keeps the old rule that a body
	// which is not valid JSON issues nothing.
	if !json.Valid(body) {
		return
	}
	// Only VALUES issue links or IDs. An object key is not a value the
	// server handed out, so keys are skipped. Each open container records
	// whether it is an object and, if so, whether its next string is a key.
	type jsonLevel struct{ object, expectKey bool }
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var levels []jsonLevel
	// valueDone marks the current object's pending value as consumed, so
	// its next string is a key again.
	valueDone := func() {
		if n := len(levels); n > 0 && levels[n-1].object {
			levels[n-1].expectKey = true
		}
	}
	for {
		token, err := decoder.Token()
		if err != nil {
			return
		}
		switch t := token.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				levels = append(levels, jsonLevel{object: t == '{', expectKey: t == '{'})
				if len(levels) > issuerQueryMaxDepth {
					return
				}
			default:
				levels = levels[:len(levels)-1]
				valueDone()
			}
		case string:
			if n := len(levels); n > 0 && levels[n-1].object && levels[n-1].expectKey {
				levels[n-1].expectKey = false
				continue
			}
			if visitString != nil && !visitString(t) {
				return
			}
			valueDone()
		case json.Number:
			if visitNumber != nil && !visitNumber(t) {
				return
			}
			valueDone()
		default:
			valueDone()
		}
	}
}

// lateMetaCharset matches a <meta> charset declaration, which a browser can
// act on after its 1024-byte prescan by re-decoding the document.
var lateMetaCharset = regexp.MustCompile(`(?i)<meta[^>]*charset`)

// asciiTransparentDocument reports whether a browser decodes this HTML so that
// its ASCII markup reads the same as the raw bytes: UTF-8 or windows-1252,
// the WHATWG fallback. A declared encoding (BOM or Content-Type) is taken at
// its word. A guessed one is trusted only when nothing in the body lets a
// browser decide differently: an escape byte (ISO-2022-JP detection), a NUL
// byte (UTF-16 without a BOM), or a charset declaration past the prescan.
func asciiTransparentDocument(body []byte, contentType string) bool {
	_, name, certain := charset.DetermineEncoding(body, contentType)
	if name != "utf-8" && name != "windows-1252" {
		return false
	}
	if certain {
		return true
	}
	if bytes.IndexByte(body, 0x1b) >= 0 || bytes.IndexByte(body, 0) >= 0 {
		return false
	}
	const prescan = 1024
	return len(body) <= prescan || !lateMetaCharset.Match(body[prescan:])
}

// sameOriginBase returns the URL an HTML document's relative references
// resolve against: its <base href> resolved against the response URL. usable
// is false when the base is unparseable or names another origin. The browser
// then resolves relative links against that other base, so falling back to
// the response URL would credit this origin with paths it never linked; the
// caller must skip relative links instead.
func sameOriginBase(responseURL *url.URL, href string) (*url.URL, bool) {
	if href == "" {
		return responseURL, true
	}
	ref, err := url.Parse(href)
	if err != nil {
		return nil, false
	}
	resolved := responseURL.ResolveReference(ref)
	host, port, ok := issuerCookieOrigin(resolved)
	responseHost, responsePort, responseOK := issuerCookieOrigin(responseURL)
	// issuerCookieOrigin admits only https, so a matching host and port is a
	// matching origin.
	if !ok || !responseOK || host != responseHost || port != responsePort {
		return nil, false
	}
	return resolved, true
}

// recordIssuerQueryAllow records an issuer-query allow. cfg is the request's
// config snapshot; under require_receipts every path that cannot durably
// record the allow returns an error the caller must treat as fail-closed.
// With require_receipts off it always returns nil (best-effort).
// Reserve capacity for every relief kind used before recording any of
// them. A single allowance fits the request reservation.
func (ic *InterceptContext) recordIssuerQueryAllows(ctx audit.LogContext, r *http.Request, target string, kinds []issuerQueryKind) error {
	selected := ic.receiptShard
	if len(kinds) > 1 {
		var err error
		selected, err = selected.ReserveNativeChild(len(kinds))
		selected, err = ic.Proxy.resolveNativeAdmission(ic.Config, selected, err)
		if err != nil {
			return err
		}
		defer selected.ReleaseNativeAdmission()
	}
	// Let the request's v3 effect settle these allows with the send they support.
	selected = withReceiptCredentialContext(selected, r.Context())
	for _, kind := range kinds {
		if err := ic.Proxy.recordIssuerQueryAllow(ic.Config, ctx, target, ic.RequestID, ic.Agent, r.Method, kind, selected); err != nil {
			return err
		}
	}
	return nil
}

func (p *Proxy) recordIssuerQueryAllow(cfg *config.Config, ctx audit.LogContext, target, requestID, agent, method string, kind issuerQueryKind, selected ...receipt.EmitOpts) error {
	requireReceipts := p.legacyReceiptsRequired(cfg)
	fail := func(err error) error {
		if requireReceipts {
			return err
		}
		return nil
	}
	if p == nil {
		return fail(errCredentialAudienceReceiptEmitterUnavailable)
	}
	parsed, err := url.Parse(target)
	if err != nil {
		return fail(fmt.Errorf("issuer query allow target: %w", err))
	}
	layer := issuerQueryReceiptExtensionKey
	switch kind {
	case issuerQueryJoinedView:
		layer = issuerJoinedViewReceiptKey
	case issuerQueryReplay:
		layer = issuerQueryReplayReceiptKey
	case issuerQueryNumericCardJoin:
		layer = issuerNumericCardJoinReceiptKey
	}
	if p.logger != nil {
		host := strings.ToLower(parsed.Hostname())
		switch kind {
		case issuerQueryJoinedView:
			p.logger.LogDLPIssuerJoinedViewAllow(ctx, host)
		case issuerQueryReplay:
			p.logger.LogIssuerQueryReplayAllow(ctx, host)
		case issuerQueryNumericCardJoin:
			p.logger.LogDLPIssuerNumericCardJoinAllow(ctx, host)
		default:
			p.logger.LogIssuerQueryAllow(ctx, host)
		}
	}
	switch kind {
	case issuerQueryObserved, issuerQueryIssuedRedirect, issuerQueryOAuthRedirect, issuerQueryPageOrigin,
		issuerQueryServerID, issuerQueryResourcePath, issuerQueryJoinedView, issuerQueryReplay, issuerQueryNumericCardJoin:
	default:
		kind = issuerQueryObserved
	}
	safeTarget := parsed.Scheme + "://" + parsed.Host + parsed.EscapedPath()
	extension := []byte(`{"` + layer + `":"` + string(kind) + `"}`)
	var shard receipt.EmitOpts
	if len(selected) > 0 {
		shard = selected[0]
	}
	// Redirect and replay callers name their transport outside interception.
	transport := "intercept"
	if kind == issuerQueryIssuedRedirect && shard.Transport != "" {
		transport = shard.Transport
	}
	if kind == issuerQueryReplay && shard.Transport == TransportForward {
		transport = TransportForward
	}
	options := receipt.EmitOpts{
		ActionID: receipt.NewActionID(), Verdict: config.ActionAllow,
		Layer: layer, Pattern: layer,
		Transport: transport, Method: method, Target: safeTarget,
		RequestID: requestID, Agent: agent, Extension: extension,
	}
	collectReceiptUpstreamEvidence(receiptEffectContext(shard), options)
	emitErr := p.emitCredentialAudienceReceipt(cfg, withReceiptShard(options, shard))
	if emitErr != nil {
		return fail(emitErr)
	}
	return nil
}
