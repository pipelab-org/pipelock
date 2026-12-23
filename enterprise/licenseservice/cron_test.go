//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package licenseservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testwait"
	"github.com/rs/zerolog"
)

func newTestCron(t *testing.T) (*RefreshCron, *testSetup) {
	t.Helper()
	ts := newTestSetup(t)
	cron := NewRefreshCron(ts.handler, ts.db, ts.ledger, zerolog.Nop())
	return cron, ts
}

func TestNewRefreshCron(t *testing.T) {
	cron, _ := newTestCron(t)
	if cron.handler == nil {
		t.Error("handler is nil")
	}
	if cron.db == nil {
		t.Error("db is nil")
	}
	if cron.ledger == nil {
		t.Error("ledger is nil")
	}
}

func TestRefreshCron_Tick_NoDueEntitlements(t *testing.T) {
	cron, _ := newTestCron(t)
	ctx := t.Context()

	// tick with no due entitlements should complete without error.
	cron.tick(ctx)
}

func TestRefreshCron_Tick_RefreshesActiveSubscription(t *testing.T) {
	cron, ts := newTestCron(t)
	ctx := t.Context()

	// Point email sender at mock.
	ts.handler.email = &EmailSender{
		apiKey:    "re_" + "test_key",
		fromEmail: "test@pipelock.dev",
		client:    ts.emailSrv.Client(),
		apiURL:    ts.emailSrv.URL,
	}

	// Insert an entitlement due for refresh.
	past := time.Now().Add(-1 * time.Hour)
	ent := testEntitlement(testSubscriptionID)
	ent.NextRefreshAt = &past
	ent.LastLicenseID = testLicenseIDOld
	if err := ts.db.Upsert(ctx, ent); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	cron.tick(ctx)

	// Verify the entitlement was refreshed (new license issued).
	got, err := ts.db.GetBySubscriptionID(ctx, testSubscriptionID)
	if err != nil {
		t.Fatalf("GetBySubscriptionID: %v", err)
	}
	if got.LastLicenseID == testLicenseIDOld {
		t.Error("license should have been refreshed but still has old ID")
	}
}

func TestRefreshCron_Tick_SkipsCanceledSubscription(t *testing.T) {
	cron, ts := newTestCron(t)
	ctx := t.Context()

	// Set up Polar mock to return canceled status.
	canceledPolar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", testContentTypeJSON)
		_, _ = fmt.Fprintf(w, `{
			"id": "%s",
			"status": "canceled",
			"customer": {"email": "%s", "metadata": {}},
			"product": {"id": "%s", "name": "%s", "metadata": {"pipelock_tier": "pro"}},
			"recurring_interval": "month",
			"current_period_end": "2026-04-12T00:00:00Z"
		}`, testSubscriptionID, testCustomerEmail, testProductID, testProductName)
	}))
	defer canceledPolar.Close()
	ts.handler.polar = NewPolarClient(testPolarAPIToken, canceledPolar.URL, defaultPolarAPIVersion)

	// Insert an entitlement due for refresh.
	past := time.Now().Add(-1 * time.Hour)
	ent := testEntitlement(testSubscriptionID)
	ent.NextRefreshAt = &past
	if err := ts.db.Upsert(ctx, ent); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	cron.tick(ctx)

	// Verify the entitlement was updated to canceled and refresh cleared.
	got, err := ts.db.GetBySubscriptionID(ctx, testSubscriptionID)
	if err != nil {
		t.Fatalf("GetBySubscriptionID: %v", err)
	}
	if got.Status != testStatusCanceled {
		t.Errorf("Status = %q, want %q", got.Status, testStatusCanceled)
	}
	if got.NextRefreshAt != nil {
		t.Error("NextRefreshAt should be nil after canceled refresh")
	}
}

func TestRefreshCron_Run_StopsOnCancel(t *testing.T) {
	cron, _ := newTestCron(t)

	ctx, cancel := context.WithCancel(t.Context())

	done := make(chan struct{})
	go func() {
		cron.Run(ctx)
		close(done)
	}()

	// Cancel immediately.
	cancel()

	select {
	case <-done:
		// Run stopped as expected.
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("Run did not stop within timeout after context cancel")
	}
}

func TestRefreshCron_RefreshOne_PolarError(t *testing.T) {
	db := openTestDB(t)
	ledger, _ := openTestLedger(t)

	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	cert, rootPub := testServiceIntermediateCert(t, pub)

	// Polar mock that always returns 500.
	errorPolar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"internal"}`))
	}))
	defer errorPolar.Close()

	cfg := &Config{
		IntermediateCert: cert,
		RootPublicKey:    rootPub,
		FoundingProCap:   50,
	}
	polar := NewPolarClient(testPolarAPIToken, errorPolar.URL, defaultPolarAPIVersion)
	email := NewEmailSender("re_"+"key", "from@test.com")

	handler, err := NewWebhookHandler(cfg, db, polar, email, ledger, priv, zerolog.Nop())
	if err != nil {
		t.Fatalf("NewWebhookHandler: %v", err)
	}

	cron := NewRefreshCron(handler, db, ledger, zerolog.Nop())
	ctx := t.Context()

	// Insert a due entitlement.
	past := time.Now().Add(-1 * time.Hour)
	ent := testEntitlement(testSubscriptionID)
	ent.NextRefreshAt = &past
	if err := db.Upsert(ctx, ent); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	// tick should log the error but not panic.
	cron.tick(ctx)
}

func TestRefreshCron_RefreshOne_DirectCall(t *testing.T) {
	cron, ts := newTestCron(t)
	ctx := t.Context()

	// Point email sender at mock.
	ts.handler.email = &EmailSender{
		apiKey:    "re_" + "test_key",
		fromEmail: "test@pipelock.dev",
		client:    ts.emailSrv.Client(),
		apiURL:    ts.emailSrv.URL,
	}

	ent := testEntitlement(testSubscriptionID)
	if err := ts.db.Upsert(ctx, ent); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	if err := cron.refreshOne(ctx, ent); err != nil {
		t.Fatalf("refreshOne: %v", err)
	}

	got, err := ts.db.GetBySubscriptionID(ctx, testSubscriptionID)
	if err != nil {
		t.Fatalf("GetBySubscriptionID: %v", err)
	}
	if got.LastLicenseID == "" {
		t.Error("license should have been issued by refreshOne")
	}
}

func TestRefreshCron_RefreshOne_CanceledSub(t *testing.T) {
	db := openTestDB(t)
	ledger, _ := openTestLedger(t)

	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	cert, rootPub := testServiceIntermediateCert(t, pub)

	canceledPolar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", testContentTypeJSON)
		_, _ = fmt.Fprintf(w, `{
			"id": "%s",
			"status": "canceled",
			"customer": {"email": "%s", "metadata": {}},
			"product": {"id": "%s", "name": "%s", "metadata": {"pipelock_tier": "pro"}},
			"recurring_interval": "month",
			"current_period_end": "2026-04-12T00:00:00Z"
		}`, testSubscriptionID, testCustomerEmail, testProductID, testProductName)
	}))
	defer canceledPolar.Close()

	cfg := &Config{
		IntermediateCert: cert,
		RootPublicKey:    rootPub,
		FoundingProCap:   50,
	}
	polar := NewPolarClient(testPolarAPIToken, canceledPolar.URL, defaultPolarAPIVersion)
	email := NewEmailSender("re_"+"key", "from@test.com")

	handler, err := NewWebhookHandler(cfg, db, polar, email, ledger, priv, zerolog.Nop())
	if err != nil {
		t.Fatalf("NewWebhookHandler: %v", err)
	}

	cron := NewRefreshCron(handler, db, ledger, zerolog.Nop())
	ctx := t.Context()

	ent := testEntitlement(testSubscriptionID)
	if err := db.Upsert(ctx, ent); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	if err := cron.refreshOne(ctx, ent); err != nil {
		t.Fatalf("refreshOne: %v", err)
	}

	got, err := db.GetBySubscriptionID(ctx, testSubscriptionID)
	if err != nil {
		t.Fatalf("GetBySubscriptionID: %v", err)
	}
	if got.Status != testStatusCanceled {
		t.Errorf("Status = %q, want %q", got.Status, testStatusCanceled)
	}
	if got.NextRefreshAt != nil {
		t.Error("NextRefreshAt should be nil for canceled sub")
	}
}

func TestIdleReadinessRecovery(t *testing.T) {
	s := newTestServer(t)
	c := NewRefreshCron(s.handler, s.handler.db, s.ledger, zerolog.Nop())
	s.handler.cfg.ProbePolarWhenIdle = true
	p := s.handler.polar
	p.lastProviderSuccess = time.Now().Add(-time.Hour)
	p.providerAttempted = true
	check := func(status int) {
		t.Helper()
		w := httptest.NewRecorder()
		s.mux.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/ready", nil))
		if w.Code != status {
			t.Fatalf("got %d, want %d", w.Code, status)
		}
	}
	check(503)
	for _, tc := range []struct {
		code int
		body string
		want int
	}{
		{503, "down", 503},
		{200, `{}`, 503},
		{200, `{"items":null,"pagination":{}}`, 503},
		{200, `{"items":[],"pagination":{"total_count":0,"max_page":0}}`, 200},
	} {
		mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.RequestURI() != "/v1/subscriptions/?limit=1" || r.Header.Get("Polar-Version") != defaultPolarAPIVersion {
				t.Error("unexpected provider request")
			}
			w.WriteHeader(tc.code)
			_, _ = w.Write([]byte(tc.body))
		}))
		p.baseURL = mock.URL
		c.tick(t.Context())
		mock.Close()
		check(tc.want)
	}
}

// A renewal that keeps failing must not hold readiness down while the provider
// answers, and a renewal that reads successfully makes the probe unnecessary.
func TestProbeWithDueRenewal(t *testing.T) {
	for _, tc := range []struct {
		name         string
		renewalCode  int
		renewalBody  string
		probeCode    int
		probes, want int
	}{
		{"missing subscription", 404, `{}`, 200, 1, 200},
		{"rejected metadata", 200, `{"customer":{"metadata":{"org":false}}}`, 200, 1, 200},
		{"provider down", 503, `{}`, 503, 1, 503},
		{"renewal read succeeded", 200, `{"id":"` + testSubscriptionID + `","status":"canceled"}`, 503, 0, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t)
			s.handler.cfg.ProbePolarWhenIdle = true
			probes := 0
			mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/subscriptions/" {
					probes++
					w.WriteHeader(tc.probeCode)
					_, _ = w.Write([]byte(`{"items":[],"pagination":{"total_count":0,"max_page":0}}`))
					return
				}
				w.WriteHeader(tc.renewalCode)
				_, _ = w.Write([]byte(tc.renewalBody))
			}))
			defer mock.Close()
			s.handler.polar.baseURL = mock.URL
			ent := testEntitlement(testSubscriptionID)
			past := time.Now().Add(-time.Hour)
			ent.NextRefreshAt = &past
			if err := s.handler.db.Upsert(t.Context(), ent); err != nil {
				t.Fatal(err)
			}
			NewRefreshCron(s.handler, s.handler.db, s.ledger, zerolog.Nop()).tick(t.Context())
			w := httptest.NewRecorder()
			s.mux.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/ready", nil))
			if probes != tc.probes || w.Code != tc.want {
				t.Fatalf("probes=%d ready=%d, want %d and %d", probes, w.Code, tc.probes, tc.want)
			}
		})
	}
}

func TestProbeFailureLog(t *testing.T) {
	s := newTestServer(t)
	s.handler.cfg.ProbePolarWhenIdle = true
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(strings.Repeat("private-body", 100000)))
	}))
	defer mock.Close()
	s.handler.polar.baseURL = mock.URL
	var logs bytes.Buffer
	NewRefreshCron(s.handler, s.handler.db, s.ledger, zerolog.New(&logs)).tick(t.Context())
	if got := logs.String(); !strings.Contains(got, `"http_status":403`) || strings.Contains(got, "private-body") {
		t.Fatalf("unexpected probe log: %s", got)
	}
}

func TestIdleProbeDisabled(t *testing.T) {
	c, ts := newTestCron(t)
	c.tick(t.Context())
	if ts.handler.polar.ProviderAttempted() {
		t.Fatal("unexpected provider read")
	}
}

func TestProbePageContract(t *testing.T) {
	for _, tc := range []struct {
		body string
		ok   bool
	}{
		{`{"items":[{"id":"a"}],"pagination":{"total_count":1,"max_page":1}}`, true},
		{`{"items":[{}],"pagination":{"total_count":1,"max_page":1}}`, false},
		{`{"items":[],"pagination":{"total_count":2,"max_page":2}}`, false},
		{`{"items":[],"pagination":{"total_count":0,"max_page":-1}}`, false},
	} {
		var page probePage
		if err := decodeVendorJSON([]byte(tc.body), &page); err != nil || page.valid() != tc.ok {
			t.Errorf("wrong page result: %v", err)
		}
	}
}

func TestProbeFailureCategories(t *testing.T) {
	for _, tc := range []struct{ name, body, reason string }{
		{"malformed", "sensitive-value", "invalid_response"},
		{"missing pagination", `{"items":[],"detail":"sensitive-value"}`, "invalid_response"},
		{"transport", "", "transport"},
		{"deadline", "", "timeout"},
		{"canceled", "", "canceled"},
		{"oversized", strings.Repeat("x", 1<<20+1), "invalid_response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t)
			mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(tc.body)) }))
			defer mock.Close()
			s.handler.polar.baseURL = mock.URL + "/sensitive-value"
			ctx := t.Context()
			if tc.reason == "transport" {
				mock.Close()
			}
			if tc.reason == "canceled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if tc.reason == "timeout" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
			}
			var logs bytes.Buffer
			NewRefreshCron(s.handler, s.handler.db, s.ledger, zerolog.New(&logs)).probeProvider(ctx)
			if got := logs.String(); !strings.Contains(got, `"reason":"`+tc.reason+`"`) || strings.Contains(got, "sensitive-value") {
				t.Fatalf("unexpected probe diagnostic: %s", got)
			}
			if !s.handler.polar.LastProviderSuccess().IsZero() {
				t.Fatal("failed probe changed success time")
			}
		})
	}
}

func TestProbeAfterListingFailure(t *testing.T) {
	for _, tc := range []struct {
		name         string
		enabled      bool
		status, want int
	}{
		{"enabled", true, 200, 200}, {"outage", true, 503, 503}, {"disabled", false, 200, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t)
			s.handler.cfg.ProbePolarWhenIdle = tc.enabled
			s.handler.polar.lastProviderSuccess = time.Now().Add(-time.Hour)
			mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.RequestURI() != "/v1/subscriptions/?limit=1" {
					t.Error("unexpected request")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{"items":[],"pagination":{"total_count":0,"max_page":0}}`))
			}))
			defer mock.Close()
			s.handler.polar.baseURL = mock.URL
			if err := s.handler.db.Close(); err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			NewRefreshCron(s.handler, s.handler.db, s.ledger, zerolog.New(&logs)).tick(t.Context())
			w := httptest.NewRecorder()
			s.mux.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/ready", nil))
			if !strings.Contains(logs.String(), "list due for refresh") || s.handler.polar.ProviderAttempted() != tc.enabled || w.Code != tc.want {
				t.Fatalf("logs=%s attempted=%v status=%d, want %d", logs.String(), s.handler.polar.ProviderAttempted(), w.Code, tc.want)
			}
		})
	}
}

func TestFirstIdleFailureLeavesCRLHandlerAvailable(t *testing.T) {
	s := newTestServer(t)
	s.handler.cfg.ProbePolarWhenIdle = true
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer mock.Close()
	s.handler.polar.baseURL = mock.URL
	NewRefreshCron(s.handler, s.handler.db, s.ledger, zerolog.Nop()).tick(t.Context())
	for path, want := range map[string]int{"/ready": http.StatusServiceUnavailable, "/health": http.StatusOK, "/crl.json": http.StatusOK} {
		w := httptest.NewRecorder()
		s.mux.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		if w.Code != want {
			t.Errorf("%s status = %d, want %d", path, w.Code, want)
		}
	}
}

func TestRefreshTerminalRevokesIssuedLicense(t *testing.T) {
	cron, ts := newTestCron(t)
	ctx := t.Context()
	now := time.Now().UTC()
	ent := testEntitlement(testSubscriptionID)
	ent.NextRefreshAt = &now
	if err := ts.db.UpsertWithLicenseIssuance(ctx, ent, LicenseIssuance{LicenseID: "lic_cron", SubscriptionID: ent.SubscriptionID, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"id":%q,"status":"revoked","product":{"metadata":{"pipelock_tier":null}}}`, testSubscriptionID)
	}))
	defer mock.Close()
	ts.handler.polar.baseURL = mock.URL
	if _, err := ts.db.db.ExecContext(ctx, "CREATE TRIGGER fail_cron_revocation BEFORE INSERT ON license_revocations BEGIN SELECT RAISE(ABORT, 'forced storage failure'); END"); err != nil {
		t.Fatal(err)
	}
	if err := cron.refreshOne(ctx, ent); err == nil {
		t.Fatal("accepted failed revocation")
	}
	pending, err := ts.db.GetBySubscriptionID(ctx, ent.SubscriptionID)
	if err != nil || pending == nil || pending.Status != statusActive || pending.NextRefreshAt == nil {
		t.Fatalf("failed revocation lost retry: %v", err)
	}
	if _, err := ts.db.db.ExecContext(ctx, "DROP TRIGGER fail_cron_revocation"); err != nil {
		t.Fatal(err)
	}
	if err := cron.refreshOne(ctx, ent); err != nil {
		t.Fatal(err)
	}
	rows, err := ts.db.ListLicenseRevocations(ctx)
	if err != nil || len(rows) != 1 || rows[0].LicenseID != "lic_cron" {
		t.Fatalf("missing revocation: %v %v", rows, err)
	}
	got, err := ts.db.GetBySubscriptionID(ctx, ent.SubscriptionID)
	if err != nil || got == nil || got.Status != statusRevoked || got.NextRefreshAt != nil || got.ProductID != ent.ProductID {
		t.Fatalf("wrong terminal state: %v", err)
	}
	// Simulate a stale due-list item after another delivery already ended it.
	stale := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"id":%q,"status":"canceled"}`, testSubscriptionID)
	}))
	defer stale.Close()
	ts.handler.polar.baseURL = stale.URL
	if err := cron.refreshOne(ctx, ent); err != nil {
		t.Fatal(err)
	}
	got, err = ts.db.GetBySubscriptionID(ctx, ent.SubscriptionID)
	if err != nil || got == nil || got.Status != statusRevoked {
		t.Errorf("stale refresh overwrote revocation: %v", err)
	}
	data, err := os.ReadFile(ts.ledger.path)
	if err != nil || bytes.Count(data, []byte(AuditSubscriptionEnd)) != 1 {
		t.Errorf("expected one subscription end audit: %v", err)
	}
}

func TestRefreshPastDueRechecksAndCannotUndoTermination(t *testing.T) {
	c, ts := newTestCron(t)
	ctx := t.Context()
	ent := testEntitlement(testSubscriptionID)
	past := time.Now().UTC().Add(-time.Minute)
	ent.NextRefreshAt = &past
	if err := ts.db.Upsert(ctx, ent); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"past_due", statusRevoked, "past_due", statusCanceled} {
		mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"id":%q,"status":%q,"product":{"metadata":{"note":true}}}`, testSubscriptionID, status)
		}))
		ts.handler.polar.baseURL = mock.URL
		if status == statusRevoked {
			if due, err := ts.db.ListDueForRefresh(ctx, time.Now()); err != nil || len(due) != 0 {
				t.Fatalf("past_due was immediately eligible: %v", err)
			}
			if err := ts.db.UpdateNextRefresh(ctx, ent.SubscriptionID, past); err != nil {
				t.Fatal(err)
			}
			cutoff := time.Now().In(time.FixedZone("UTC-5", -5*60*60))
			if due, err := ts.db.ListDueForRefresh(ctx, cutoff); err != nil || len(due) != 1 {
				t.Fatalf("due count = %d, err = %v", len(due), err)
			}
			c.tick(ctx)
		} else if err := c.refreshOne(ctx, ent); err != nil {
			t.Error(err)
		}
		mock.Close()
	}
	got, err := ts.db.GetBySubscriptionID(ctx, ent.SubscriptionID)
	if err != nil || got == nil || got.Status != statusRevoked || got.NextRefreshAt != nil {
		t.Errorf("lost terminal state: %+v %v", got, err)
	}
	if countLicenseIssuances(t, ts.db, testSubscriptionID) != 0 {
		t.Fatal("nonactive refresh issued a license")
	}
}

func TestRefreshRejectsInvalidSubscription(t *testing.T) {
	c, ts := newTestCron(t)
	ctx := t.Context()
	ent := testEntitlement(testSubscriptionID)
	if err := ts.db.Upsert(ctx, ent); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{}`, `{"id":"sub_test123","status":" "}`, `{"id":"other","status":"past_due"}`, `{"id":"other","status":"active"}`} {
		mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprint(w, body)
		}))
		ts.handler.polar.baseURL = mock.URL
		err := c.refreshOne(ctx, ent)
		mock.Close()
		if err == nil {
			t.Errorf("accepted invalid subscription %s", body)
		}
		got, err := ts.db.GetBySubscriptionID(ctx, ent.SubscriptionID)
		if err != nil || got == nil || got.Status != ent.Status {
			t.Fatalf("changed stored status for %s: %+v %v", body, got, err)
		}
	}
}

func TestRefreshAcrossStoredOffsets(t *testing.T) {
	_, ts := newTestCron(t)
	ctx := t.Context()
	cutoff := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	for i, hours := range []int{5, -5, 0} {
		ent := testEntitlement(fmt.Sprintf("offset-%d", i))
		when := cutoff.Add(time.Duration(i-1) * time.Hour).In(time.FixedZone("LOC", hours*3600))
		ent.NextRefreshAt = &when
		if err := ts.db.Upsert(ctx, ent); err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			when = cutoff.Add(time.Minute).In(when.Location())
			if err := ts.db.UpdateNextRefresh(ctx, ent.SubscriptionID, when); err != nil {
				t.Fatal(err)
			}
		}
		stored, err := ts.db.GetBySubscriptionID(ctx, ent.SubscriptionID)
		if err != nil || stored == nil || stored.NextRefreshAt == nil {
			t.Fatalf("missing refresh time: %v", err)
		}
		if _, offset := stored.NextRefreshAt.Zone(); offset != 0 || !stored.NextRefreshAt.Equal(when) {
			t.Fatalf("stored %v, want %v", stored.NextRefreshAt, when.UTC())
		}
		// Simulate rows written before timestamp normalization.
		if i == 2 {
			when = cutoff
		}
		if _, err := ts.db.db.ExecContext(ctx, "UPDATE entitlements SET next_refresh_at = ? WHERE subscription_id = ?", when, ent.SubscriptionID); err != nil {
			t.Fatal(err)
		}
	}
	due, err := ts.db.ListDueForRefresh(ctx, cutoff)
	if err != nil || len(due) != 2 || due[0].SubscriptionID != "offset-0" || due[1].SubscriptionID != "offset-2" {
		t.Fatalf("incorrect due selection: %v %v", due, err)
	}
}

func TestIntermediateRefreshYieldsToOtherDueWork(t *testing.T) {
	c, ts := newTestCron(t)
	ctx := t.Context()
	old := testEntitlement(testSubscriptionID)
	other := testEntitlement("other")
	past := time.Now().UTC().Add(-time.Hour)
	recent := past.Add(time.Minute)
	old.NextRefreshAt, other.NextRefreshAt = &past, &recent
	for _, ent := range []*Entitlement{old, other} {
		if err := ts.db.Upsert(ctx, ent); err != nil {
			t.Fatal(err)
		}
	}
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"id":%q,"status":"past_due"}`, testSubscriptionID)
	}))
	defer mock.Close()
	ts.handler.polar.baseURL = mock.URL
	if err := c.refreshOne(ctx, old); err != nil {
		t.Fatal(err)
	}
	due, err := ts.db.ListDueForRefresh(ctx, time.Now())
	if err != nil || len(due) != 1 || due[0].SubscriptionID != other.SubscriptionID {
		t.Fatalf("intermediate retry did not yield: %v", err)
	}
}

func TestIntermediateRefreshPreservesConcurrentRenewal(t *testing.T) {
	c, ts := newTestCron(t)
	ctx := t.Context()
	ent := testEntitlement(testSubscriptionID)
	past := time.Now().UTC().Add(-time.Hour)
	ent.NextRefreshAt = &past
	if err := ts.db.Upsert(ctx, ent); err != nil {
		t.Fatal(err)
	}
	due, err := ts.db.ListDueForRefresh(ctx, time.Now())
	if err != nil || len(due) != 1 {
		t.Fatalf("due count %d: %v", len(due), err)
	}
	future := time.Now().UTC().Add(time.Hour)
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Commit a renewal after the request starts but before the older
		// provider snapshot reaches the worker.
		renewed := *ent
		renewed.LastLicenseID = "renewed"
		renewed.NextRefreshAt = &future
		if err := ts.db.Upsert(ctx, &renewed); err != nil {
			t.Error(err)
		}
		_, _ = fmt.Fprintf(w, `{"id":%q,"status":"past_due"}`, testSubscriptionID)
	}))
	defer mock.Close()
	ts.handler.polar.baseURL = mock.URL
	if err := c.refreshOne(ctx, due[0]); err != nil {
		t.Fatal(err)
	}
	got, err := ts.db.GetBySubscriptionID(ctx, testSubscriptionID)
	if err != nil || got == nil || got.Status != statusActive || got.LastLicenseID != "renewed" || got.NextRefreshAt == nil || !got.NextRefreshAt.Equal(future) {
		t.Fatalf("stale refresh changed renewed state: %+v %v", got, err)
	}
}

func TestActiveRefreshPreservesConcurrentWebhook(t *testing.T) {
	c, ts := newTestCron(t)
	ctx := t.Context()
	ent := testEntitlement(testSubscriptionID)
	ent.Status = "past_due"
	past := time.Now().UTC().Add(-time.Hour)
	ent.NextRefreshAt = &past
	if err := ts.db.Upsert(ctx, ent); err != nil {
		t.Fatal(err)
	}
	due, err := ts.db.ListDueForRefresh(ctx, time.Now())
	if err != nil || len(due) != 1 {
		t.Fatalf("due count %d: %v", len(due), err)
	}
	stale := testActiveSubscription(testProductID, tierPro)
	stale.CurrentPeriodEnd = time.Now().UTC().Add(24 * time.Hour)
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		newer := testActiveSubscription(testProductID, tierEnterprise)
		newer.CurrentPeriodEnd = stale.CurrentPeriodEnd
		newer.Customer.Email = testEmailNew
		if err := ts.handler.processSubscriptionDelivery(ctx, newer, EventSubscriptionCreated, testWebhookMsgID); err != nil {
			t.Error(err)
		}
		if err := json.NewEncoder(w).Encode(stale); err != nil {
			t.Error(err)
		}
	}))
	defer mock.Close()
	ts.handler.polar.baseURL = mock.URL
	if err := c.refreshOne(ctx, due[0]); err != nil {
		t.Fatal(err)
	}
	got, err := ts.db.GetBySubscriptionID(ctx, testSubscriptionID)
	if err != nil || got == nil || got.CustomerEmail != testEmailNew || got.Tier != tierEnterprise {
		t.Errorf("refresh overwrote webhook recipient or tier: %v", err)
	}
	if n := countLicenseIssuances(t, ts.db, testSubscriptionID); n != 1 {
		t.Fatalf("got %d issuances, want only the webhook issuance", n)
	}
}

func TestFirstIntermediateRecoversWithoutWebhook(t *testing.T) {
	c, ts := newTestCron(t)
	ctx := t.Context()
	sub := testActiveSubscription(testProductID, tierPro)
	sub.Status = "past_due"
	if err := ts.handler.processSubscription(ctx, sub); err != nil {
		t.Fatal(err)
	}
	if countLicenseIssuances(t, ts.db, sub.ID) != 0 {
		t.Fatal("intermediate state issued a license")
	}
	c.tick(ctx)
	if countLicenseIssuances(t, ts.db, sub.ID) != 1 {
		t.Fatal("first intermediate delivery never refreshed")
	}
}

func TestFoundingRefreshFailurePreservesRetry(t *testing.T) {
	c, ts := newTestCron(t)
	ctx := t.Context()
	ent := testEntitlement(testSubscriptionID)
	ent.Status = "past_due"
	ent.LastLicenseID = testLicenseIDOld
	ent.LastDeliveryStatus = testDeliveryStatusSent
	past := time.Now().UTC().Add(-time.Hour)
	ent.NextRefreshAt = &past
	if err := ts.db.Upsert(ctx, ent); err != nil {
		t.Fatal(err)
	}
	sub := testActiveSubscription(testProductID, tierFoundingPro)
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := json.NewEncoder(w).Encode(sub); err != nil {
			t.Error(err)
		}
	}))
	defer mock.Close()
	ts.handler.polar.baseURL = mock.URL
	cert := ts.handler.intermediateCert
	ts.handler.intermediateCert = nil
	if err := c.refreshOne(ctx, ent); err == nil {
		t.Fatal("expected certificate verification failure")
	}
	ts.handler.intermediateCert = cert
	due, err := ts.db.ListDueForRefresh(ctx, time.Now())
	if err != nil || len(due) != 1 || due[0].LastLicenseID != testLicenseIDOld ||
		due[0].LastDeliveryStatus != testDeliveryStatusSent || due[0].FoundingReservedAt == nil ||
		due[0].Status != ent.Status || due[0].Tier != ent.Tier {
		t.Fatalf("reservation lost prior state or retry: %v", err)
	}
	c.tick(ctx)
	if countLicenseIssuances(t, ts.db, sub.ID) != 1 {
		t.Fatal("retry did not recover")
	}
}

func TestDelayedWebhookPreservesRefresh(t *testing.T) {
	c, ts := newTestCron(t)
	ctx := t.Context()
	ent := testEntitlement(testSubscriptionID)
	past := time.Now().UTC().Add(-time.Hour)
	ent.Status, ent.NextRefreshAt = "past_due", &past
	if err := ts.db.Upsert(ctx, ent); err != nil {
		t.Fatal(err)
	}
	newer := testActiveSubscription(testProductID, tierEnterprise)
	newer.CurrentPeriodEnd = time.Now().UTC().Add(24 * time.Hour)
	newer.Customer.Email = testEmailNew
	stale := testActiveSubscription(testProductID, tierPro)
	stale.CurrentPeriodEnd = newer.CurrentPeriodEnd
	var calls atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		result := newer
		if calls.Add(1) == 1 {
			if err := c.refreshOne(ctx, ent); err != nil {
				t.Error(err)
			}
			result = stale
		}
		if err := json.NewEncoder(w).Encode(result); err != nil {
			t.Error(err)
		}
	}))
	defer mock.Close()
	ts.handler.polar.baseURL = mock.URL
	event := &PolarWebhookEvent{Type: EventSubscriptionCreated, Data: json.RawMessage(testSubscriptionJSON)}
	if err := ts.handler.HandleEventDelivery(ctx, event, testWebhookMsgID); err != nil {
		t.Fatal(err)
	}
	got, err := ts.db.GetBySubscriptionID(ctx, ent.SubscriptionID)
	if err != nil || got == nil || got.CustomerEmail != testEmailNew || got.Tier != tierEnterprise || countLicenseIssuances(t, ts.db, ent.SubscriptionID) != 1 {
		t.Fatalf("stale webhook replaced refresh: %v", err)
	}
}

func TestWebhookRepeatedContentionLeavesDeliveryUncommitted(t *testing.T) {
	ts := newTestSetup(t)
	ctx := t.Context()
	var calls atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ent := testEntitlement(testSubscriptionID)
		ent.LastLicenseID = fmt.Sprintf("renewed-%d", calls.Add(1))
		if err := ts.db.Upsert(ctx, ent); err != nil {
			t.Error(err)
		}
		if err := json.NewEncoder(w).Encode(testActiveSubscription(testProductID, tierPro)); err != nil {
			t.Error(err)
		}
	}))
	defer mock.Close()
	ts.handler.polar.baseURL = mock.URL
	event := &PolarWebhookEvent{Type: EventSubscriptionCreated, Data: json.RawMessage(testSubscriptionJSON)}
	if err := ts.handler.HandleEventDelivery(ctx, event, testWebhookMsgID); err == nil || calls.Load() != 2 {
		t.Fatalf("expected retryable error after two reads, got %v after %d", err, calls.Load())
	}
	committed, err := ts.db.WebhookCommitted(ctx, testWebhookMsgID)
	if err != nil || committed || countLicenseIssuances(t, ts.db, testSubscriptionID) != 0 {
		t.Fatalf("unexpected webhook commit or issuance: %v", err)
	}
}

func TestConcurrentCommittedDeliverySkipsSecondRead(t *testing.T) {
	for _, status := range []string{statusActive, statusCanceled} {
		t.Run(status, func(t *testing.T) {
			ts := newTestSetup(t)
			ctx := t.Context()
			var calls atomic.Int32
			var sends atomic.Int32
			email := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				sends.Add(1)
				_, _ = w.Write([]byte(`{"id":"ok"}`))
			}))
			defer email.Close()
			ts.handler.email = &EmailSender{apiKey: "test", fromEmail: testCustomerEmail, client: email.Client(), apiURL: email.URL}
			sub := testActiveSubscription(testProductID, tierPro)
			if status == statusCanceled {
				if err := ts.handler.processSubscription(ctx, sub); err != nil {
					t.Fatal(err)
				}
				sends.Store(0)
			}
			sub.Status = status
			mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if calls.Add(1) > 1 {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				if err := ts.handler.processSubscriptionDelivery(ctx, sub, EventSubscriptionCreated, testWebhookMsgID); err != nil {
					t.Error(err)
				}
				if err := json.NewEncoder(w).Encode(sub); err != nil {
					t.Error(err)
				}
			}))
			defer mock.Close()
			ts.handler.polar.baseURL = mock.URL
			event := &PolarWebhookEvent{Type: EventSubscriptionCreated, Data: json.RawMessage(testSubscriptionJSON)}
			if err := ts.handler.HandleEventDelivery(ctx, event, testWebhookMsgID); err != nil || calls.Load() != 1 || sends.Load() != 1 {
				t.Fatalf("reads=%d sends=%d err=%v", calls.Load(), sends.Load(), err)
			}
		})
	}
}

func TestCronEmailRetryDoesNotRemint(t *testing.T) {
	for _, failAgain := range []bool{false, true} {
		c, ts := newTestCron(t)
		ctx := t.Context()
		var sends atomic.Int32
		email := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if sends.Add(1) == 1 || failAgain {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_, _ = w.Write([]byte(`{"id":"ok"}`))
		}))
		ts.handler.email = &EmailSender{apiKey: "test", fromEmail: testCustomerEmail, client: email.Client(), apiURL: email.URL}
		sub := testActiveSubscription(testProductID, tierPro)
		sub.Status = "past_due"
		if err := ts.handler.processSubscription(ctx, sub); err != nil {
			t.Fatal(err)
		}
		c.tick(ctx)
		c.tick(ctx)
		c.tick(ctx)
		email.Close()
		got, err := ts.db.GetBySubscriptionID(ctx, sub.ID)
		want := "sent"
		if failAgain {
			want = "failed"
		}
		if err != nil || got == nil || got.LastDeliveryStatus != want || sends.Load() != 2 || countLicenseIssuances(t, ts.db, sub.ID) != 1 {
			t.Fatalf("retry sends=%d, want two attempts and one issuance ending %s: %v", sends.Load(), want, err)
		}
	}
}

func TestExpiredCheckoutLeavesRefreshQueue(t *testing.T) {
	c, ts := newTestCron(t)
	ctx := t.Context()
	sub := testActiveSubscription(testProductID, tierPro)
	sub.Status = "incomplete_expired"
	if err := ts.handler.processSubscription(ctx, sub); err != nil {
		t.Fatal(err)
	}
	if due, err := ts.db.ListDueForRefresh(ctx, time.Now()); err != nil || len(due) != 0 {
		t.Fatalf("expired checkout scheduled: %v", err)
	}
	sub.Status = "incomplete"
	if err := ts.handler.processSubscription(ctx, sub); err != nil {
		t.Fatal(err)
	}
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"id":%q,"status":"incomplete_expired"}`, sub.ID)
	}))
	defer mock.Close()
	ts.handler.polar.baseURL = mock.URL
	c.tick(ctx)
	got, err := ts.db.GetBySubscriptionID(ctx, sub.ID)
	if err != nil || got == nil || got.Status != "incomplete_expired" || got.NextRefreshAt != nil {
		t.Fatalf("expired checkout kept polling: %v", err)
	}
}

func TestLateEmailResultCannotChangeReplacement(t *testing.T) {
	c, ts := newTestCron(t)
	ctx := t.Context()
	ent := testEntitlement(testSubscriptionID)
	ent.LastLicenseID = "new"
	ent.LastDeliveryStatus = cronPending
	later := time.Now().Add(time.Hour)
	ent.NextRefreshAt = &later
	if err := ts.db.Upsert(ctx, ent); err != nil {
		t.Fatal(err)
	}
	for _, result := range []string{"sent", "failed"} {
		if err := ts.db.UpdateDeliveryStatus(ctx, ent.SubscriptionID, "old", result, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	old := *ent
	old.LastLicenseID = "old"
	if err := c.refreshOne(ctx, &old); err != nil {
		t.Fatal(err)
	}
	got, err := ts.db.GetBySubscriptionID(ctx, ent.SubscriptionID)
	if err != nil || got == nil || got.LastDeliveryStatus != cronPending || got.LastDeliveryAttemptAt != nil {
		t.Fatalf("replacement changed: %v", err)
	}
}

func TestCronRecoversInterruptedDelivery(t *testing.T) {
	c, ts := newTestCron(t)
	ctx := t.Context()
	sub := testActiveSubscription(testProductID, tierPro)
	if err := ts.handler.processSubscription(ctx, sub); err != nil {
		t.Fatal(err)
	}
	got, err := ts.db.GetBySubscriptionID(ctx, sub.ID)
	if err != nil || got == nil {
		t.Fatalf("load: %v", err)
	}
	if err := ts.db.UpdateDeliveryStatus(ctx, sub.ID, got.LastLicenseID, cronPending, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.tick(ctx)
	after, err := ts.db.GetBySubscriptionID(ctx, sub.ID)
	if err != nil || after == nil || after.LastLicenseID != got.LastLicenseID || after.LastDeliveryStatus != "sent" {
		t.Fatalf("pending delivery did not recover: %v", err)
	}
}

func TestIncompleteCheckoutBacksOff(t *testing.T) {
	c, ts := newTestCron(t)
	ctx := t.Context()
	sub := testActiveSubscription(testProductID, tierPro)
	sub.Status = "incomplete"
	if err := ts.handler.processSubscription(ctx, sub); err != nil {
		t.Fatal(err)
	}
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"id":%q,"status":"incomplete"}`, sub.ID)
	}))
	defer mock.Close()
	ts.handler.polar.baseURL = mock.URL
	before := time.Now()
	c.tick(ctx)
	got, err := ts.db.GetBySubscriptionID(ctx, sub.ID)
	if err != nil || got == nil || got.NextRefreshAt == nil || got.NextRefreshAt.Before(before.Add(cronCheckInterval)) {
		t.Fatalf("checkout still immediately due: %v", err)
	}
}

func TestScheduledRetryRequiresCurrentPolarDecision(t *testing.T) {
	for _, status := range []string{statusCanceled, "past_due", "unavailable", "replaced", "delivered"} {
		t.Run(status, func(t *testing.T) {
			c, ts := newTestCron(t)
			ctx := t.Context()
			sub := testActiveSubscription(testProductID, tierPro)
			if err := ts.handler.processSubscription(ctx, sub); err != nil {
				t.Fatal(err)
			}
			ent, err := ts.db.GetBySubscriptionID(ctx, sub.ID)
			if err != nil || ent == nil {
				t.Fatalf("load: %v", err)
			}
			if err := ts.db.UpdateDeliveryStatus(ctx, sub.ID, ent.LastLicenseID, cronFailed, time.Now()); err != nil {
				t.Fatal(err)
			}
			var sends, reads atomic.Int32
			email := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				sends.Add(1)
				_, _ = w.Write([]byte(`{"id":"ok"}`))
			}))
			defer email.Close()
			ts.handler.email = &EmailSender{apiKey: "test", fromEmail: testCustomerEmail, client: email.Client(), apiURL: email.URL}
			mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reads.Add(1)
				switch status {
				case "unavailable":
					w.WriteHeader(http.StatusBadGateway)
					return
				case "replaced":
					ent.LastLicenseID = "replacement"
					ent.LastDeliveryStatus = cronPending
					if err := ts.db.Upsert(ctx, ent); err != nil {
						t.Error(err)
					}
				case "delivered":
					if err := ts.db.UpdateDeliveryStatus(ctx, sub.ID, ent.LastLicenseID, "sent", time.Now()); err != nil {
						t.Error(err)
					}
				default:
					sub.Status = status
				}
				if err := json.NewEncoder(w).Encode(sub); err != nil {
					t.Error(err)
				}
			}))
			defer mock.Close()
			ts.handler.polar.baseURL = mock.URL
			c.tick(ctx)
			got, err := ts.db.GetBySubscriptionID(ctx, sub.ID)
			if err != nil || got == nil || reads.Load() != 1 || sends.Load() != 0 || countLicenseIssuances(t, ts.db, sub.ID) != 1 {
				t.Fatalf("reads %d sends %d, want one read and no delivery or issuance: %v", reads.Load(), sends.Load(), err)
			}
			switch status {
			case statusCanceled:
				if got.Status != statusCanceled || got.NextRefreshAt != nil {
					t.Fatal("terminal retry not persisted")
				}
			case "past_due":
				if got.Status != status || got.NextRefreshAt == nil || !got.NextRefreshAt.After(time.Now()) {
					t.Fatal("lost intermediate recheck")
				}
			case "unavailable":
				if got.LastDeliveryStatus != cronFailed {
					t.Fatal("lost retry on provider failure")
				}
			}
		})
	}
}

func restartWithTestCertificate(t *testing.T, c *RefreshCron, ts *testSetup) func(string, time.Duration) {
	t.Helper()
	root, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub := ts.handler.privateKey.Public().(ed25519.PublicKey)
	now := time.Now()
	return func(serial string, lifetime time.Duration) {
		cfg := *ts.handler.cfg
		cfg.RootPublicKey = root
		cfg.IntermediateCert = testServiceIntermediateCertWithRoot(t, key, pub, serial, now.Add(-time.Hour), now.Add(lifetime))
		h, err := NewWebhookHandler(&cfg, ts.db, ts.handler.polar, ts.handler.email, ts.ledger, ts.handler.privateKey, zerolog.Nop())
		if err != nil {
			t.Fatal(err)
		}
		ts.handler = h
		c.handler = h
	}
}

func TestOverdueScheduledRetryDoesNotRemintClampedLicense(t *testing.T) {
	c, ts := newTestCron(t)
	ctx := t.Context()
	restart := restartWithTestCertificate(t, c, ts)
	restart("short", 24*time.Hour)
	var sends atomic.Int32
	email := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sends.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer email.Close()
	ts.handler.email = &EmailSender{apiKey: "test", fromEmail: testCustomerEmail, client: email.Client(), apiURL: email.URL}
	sub := testActiveSubscription(testProductID, tierPro)
	sub.Status = "past_due"
	if err := ts.handler.processSubscription(ctx, sub); err != nil {
		t.Fatal(err)
	}
	c.tick(ctx)
	c.tick(ctx)
	c.tick(ctx)
	if n := countLicenseIssuances(t, ts.db, sub.ID); n != 1 || sends.Load() != 2 {
		t.Fatalf("got %d issuances and %d sends, want one issuance and two attempts", n, sends.Load())
	}
	restart("long", 90*24*time.Hour)
	c.tick(ctx)
	if n := countLicenseIssuances(t, ts.db, sub.ID); n != 2 {
		t.Fatalf("renewal did not resume with longer certificate: %d", n)
	}
}

func TestScheduledRetryUsesChangedPolarGrant(t *testing.T) {
	for _, state := range []string{"direct", "past_due"} {
		t.Run(state, func(t *testing.T) {
			c, ts := newTestCron(t)
			ctx := t.Context()
			sub := testActiveSubscription(testProductID, tierPro)
			if err := ts.handler.processSubscription(ctx, sub); err != nil {
				t.Fatal(err)
			}
			ent, err := ts.db.GetBySubscriptionID(ctx, sub.ID)
			if err != nil || ent == nil {
				t.Fatalf("load: %v", err)
			}
			if err := ts.db.UpdateDeliveryStatus(ctx, sub.ID, ent.LastLicenseID, cronFailed, time.Now()); err != nil {
				t.Fatal(err)
			}
			sub.Customer.Email = testEmailNew
			sub.Customer.Metadata["org"] = "updated"
			if state == "past_due" {
				sub.Status = state
				if err := ts.handler.processSubscription(ctx, sub); err != nil {
					t.Fatal(err)
				}
				pending, err := ts.db.GetBySubscriptionID(ctx, sub.ID)
				if err != nil || pending == nil || pending.CustomerEmail != ent.CustomerEmail || pending.Org != ent.Org {
					t.Fatalf("intermediate update replaced the signed recipient: %v", err)
				}
				if err := ts.db.UpdateNextRefresh(ctx, sub.ID, time.Now().Add(-time.Minute)); err != nil {
					t.Fatal(err)
				}
				sub.Status = statusActive
			}
			mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if err := json.NewEncoder(w).Encode(sub); err != nil {
					t.Error(err)
				}
			}))
			defer mock.Close()
			ts.handler.polar.baseURL = mock.URL
			c.tick(ctx)
			got, err := ts.db.GetBySubscriptionID(ctx, sub.ID)
			if err != nil || got == nil || got.LastLicenseID == ent.LastLicenseID || got.CustomerEmail != testEmailNew || got.Org != "updated" || got.LastDeliveryStatus != "sent" {
				t.Fatalf("did not issue for current grant: %v", err)
			}
		})
	}
}

func TestClampedWebhookDeliveryGetsOneRetry(t *testing.T) {
	for _, scenario := range []string{"failed", "pending", "permanent_failure", "sent", "pending_resend", "failed_resend"} {
		t.Run(scenario, func(t *testing.T) {
			c, ts := newTestCron(t)
			ctx := t.Context()
			restart := restartWithTestCertificate(t, c, ts)
			restart("short", 24*time.Hour)
			failedResend := strings.HasSuffix(scenario, "_resend")
			var sends atomic.Int32
			email := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				attempt := sends.Add(1)
				if scenario == "permanent_failure" || (failedResend && attempt == 2) || (scenario != "sent" && attempt == 1) {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				_, _ = w.Write([]byte(`{"id":"ok"}`))
			}))
			defer email.Close()
			ts.handler.email = &EmailSender{apiKey: "test", fromEmail: testCustomerEmail, client: email.Client(), apiURL: email.URL}
			event := &PolarWebhookEvent{Type: EventSubscriptionCreated, Data: json.RawMessage(testSubscriptionJSON)}
			if err := ts.handler.HandleEventDelivery(ctx, event, testWebhookMsgID); err != nil {
				t.Fatal(err)
			}
			first, err := ts.db.GetBySubscriptionID(ctx, testSubscriptionID)
			if err != nil || first == nil || first.NextRefreshAt == nil || first.NextRefreshAt.After(time.Now()) {
				t.Fatalf("expected due webhook issuance: %v", err)
			}
			if scenario == "pending" || scenario == "pending_resend" {
				if err := ts.db.UpdateDeliveryStatus(ctx, testSubscriptionID, first.LastLicenseID, "pending", *first.LastLicenseIssuedAt); err != nil {
					t.Fatal(err)
				}
			}
			if failedResend {
				sent, sendErr := ts.handler.ResendLicensesForEmail(ctx, first.CustomerEmail, first.LastLicenseIssuedAt.Add(time.Minute))
				if sendErr == nil || sent != 0 || sends.Load() != 2 {
					t.Fatalf("expected a failed manual resend: %d, %v", sent, sendErr)
				}
				restart("short", 24*time.Hour)
			}
			c.tick(ctx)
			restart("short", 24*time.Hour)
			c.tick(ctx)
			wantSends := int32(2)
			if failedResend {
				wantSends++
			}
			if scenario == "sent" {
				wantSends = 1
			}
			wantStatus := "sent"
			if scenario == "permanent_failure" {
				wantStatus = "failed"
			}
			got, err := ts.db.GetBySubscriptionID(ctx, testSubscriptionID)
			if err != nil || got == nil || got.LastLicenseID != first.LastLicenseID || got.LastDeliveryStatus != wantStatus || sends.Load() != wantSends || countLicenseIssuances(t, ts.db, testSubscriptionID) != 1 {
				t.Fatalf("got %d attempts, want %d ending %s with original license: %v", sends.Load(), wantSends, wantStatus, err)
			}
		})
	}
}

func TestRecoveredClampedGrantReusesWebhookLicense(t *testing.T) {
	c, ts := newTestCron(t)
	ctx := t.Context()
	restartWithTestCertificate(t, c, ts)("short", 24*time.Hour)
	var sends atomic.Int32
	mail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if sends.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"id":"ok"}`))
	}))
	defer mail.Close()
	ts.handler.email = &EmailSender{apiKey: "test", fromEmail: testCustomerEmail, client: mail.Client(), apiURL: mail.URL}
	event := &PolarWebhookEvent{Type: EventSubscriptionCreated, Data: json.RawMessage(testSubscriptionJSON)}
	if err := ts.handler.HandleEventDelivery(ctx, event, testWebhookMsgID); err != nil {
		t.Fatal(err)
	}
	row, err := ts.db.GetBySubscriptionID(ctx, testSubscriptionID)
	if err != nil || row == nil {
		t.Fatalf("first issuance: %v", err)
	}
	intermediate := testActiveSubscription("intermediate-product", tierEnterprise)
	intermediate.RecurringInterval = testIntervalYear
	intermediate.Status = "past_due"
	intermediate.CurrentPeriodEnd = row.CurrentPeriodEnd.Add(24 * time.Hour)
	if err := ts.handler.processSubscriptionDelivery(ctx, intermediate, EventSubscriptionCreated, "intermediate-repro"); err != nil {
		t.Fatal(err)
	}
	c.tick(ctx)
	got, err := ts.db.GetBySubscriptionID(ctx, testSubscriptionID)
	if err != nil || got == nil || got.LastLicenseID != row.LastLicenseID || got.Status != statusActive || got.LastDeliveryStatus != "sent" || sends.Load() != 2 {
		t.Fatalf("expected active, original license delivered on second attempt: sends=%d err=%v", sends.Load(), err)
	}
	if !got.CurrentPeriodEnd.Equal(row.CurrentPeriodEnd) || got.Tier != row.Tier ||
		got.ProductID != row.ProductID || got.BillingInterval != row.BillingInterval ||
		got.Features != row.Features || got.Founding != row.Founding {
		t.Fatalf("recovered stale grant: %s %s %s %v %s", got.ProductID, got.Tier, got.BillingInterval, got.CurrentPeriodEnd, got.Features)
	}
}

func TestCommittedIntermediateCannotResendLaterLicense(t *testing.T) {
	c, ts := newTestCron(t)
	ctx := t.Context()
	var sends atomic.Int32
	mail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { sends.Add(1); w.WriteHeader(http.StatusBadGateway) }))
	defer mail.Close()
	ts.handler.email = &EmailSender{apiKey: "test", fromEmail: testCustomerEmail, client: mail.Client(), apiURL: mail.URL}
	sub := testActiveSubscription(testProductID, tierPro)
	sub.Status = "past_due"
	if err := ts.handler.processSubscriptionDelivery(ctx, sub, EventSubscriptionCreated, testWebhookMsgID); err != nil {
		t.Fatal(err)
	}
	event := &PolarWebhookEvent{Type: EventSubscriptionCreated, Data: json.RawMessage(testSubscriptionJSON)}
	var logs bytes.Buffer
	ts.handler.log = zerolog.New(&logs)
	for i := int32(1); i <= 2; i++ {
		c.tick(ctx)
		if err := ts.handler.HandleEventDelivery(ctx, event, testWebhookMsgID); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(logs.String(), "skipped unbound webhook resend") || !strings.Contains(logs.String(), testSubscriptionID) || strings.Contains(logs.String(), testCustomerEmail) {
			t.Fatal("expected a skipped resend diagnostic with subscription ID and no recipient")
		}
		logs.Reset()
		if sends.Load() != i {
			t.Fatalf("old receipt sent a later license: %d attempts after %d ticks", sends.Load(), i)
		}
	}
}

func TestFailedIntermediateReadYieldsToDueWork(t *testing.T) {
	c, ts := newTestCron(t)
	ctx := t.Context()
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer mock.Close()
	ts.handler.polar.baseURL = mock.URL
	past := time.Now().UTC().Add(-time.Hour)
	for _, status := range []string{"past_due", "unknown_intermediate", statusActive} {
		ent := testEntitlement(testSubscriptionID)
		ent.Status, ent.NextRefreshAt = status, &past
		if status != "past_due" {
			ent.LastLicenseID = "existing-license"
		}
		if err := ts.db.Upsert(ctx, ent); err != nil {
			t.Fatal(err)
		}
		if err := c.refreshOne(ctx, ent); err == nil {
			t.Fatal("expected provider error")
		}
		got, err := ts.db.GetBySubscriptionID(ctx, testSubscriptionID)
		if err != nil || got == nil || got.NextRefreshAt == nil || got.Status != status || got.LastLicenseID != ent.LastLicenseID {
			t.Fatalf("%s: failed read changed stored grant: %v", status, err)
		}
		if status == statusActive {
			if !got.NextRefreshAt.Equal(past) {
				t.Fatal("failed active renewal lost its place")
			}
		} else if !got.NextRefreshAt.After(time.Now()) {
			t.Fatalf("%s: failed read did not yield", status)
		}
	}
}

// A pass that sees past_due reschedules the row for polling. Recovery must put
// the renewal date back, or the following pass issues a second license.
func TestRecoveredRetryRestoresRenewalDate(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		failAgain, readFails bool
		wantDelivery         string
	}{
		{name: "delivered", wantDelivery: "sent"},
		{name: "second email fails", failAgain: true, wantDelivery: "failed"},
		{name: "provider read fails while past due", readFails: true, wantDelivery: "sent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ts := newTestCron(t)
			ctx := t.Context()
			var sends atomic.Int32
			mail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if sends.Add(1) == 1 || tc.failAgain {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				_, _ = w.Write([]byte(`{"id":"ok"}`))
			}))
			defer mail.Close()
			ts.handler.email = &EmailSender{apiKey: "test", fromEmail: testCustomerEmail, client: mail.Client(), apiURL: mail.URL}

			sub := testActiveSubscription(testProductID, tierPro)
			unavailable := false
			polar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if unavailable {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				if err := json.NewEncoder(w).Encode(sub); err != nil {
					t.Error(err)
				}
			}))
			defer polar.Close()
			ts.handler.polar.baseURL = polar.URL

			load := func() *Entitlement {
				t.Helper()
				row, err := ts.db.GetBySubscriptionID(ctx, sub.ID)
				if err != nil || row == nil || row.NextRefreshAt == nil {
					t.Fatalf("load scheduled row: %v", err)
				}
				return row
			}

			sub.Status = "past_due"
			if err := ts.handler.processSubscription(ctx, sub); err != nil {
				t.Fatal(err)
			}
			sub.Status = statusActive
			c.tick(ctx)
			issued := load()
			if issued.LastDeliveryStatus != cronFailed || !issued.NextRefreshAt.After(time.Now()) {
				t.Fatalf("expected an unsent license with a future renewal, got delivery %q", issued.LastDeliveryStatus)
			}

			sub.Status = "past_due"
			c.tick(ctx)
			if row := load(); row.Status != "past_due" || !row.NextRefreshAt.After(time.Now()) {
				t.Fatalf("expected past_due polling, got status %q", row.Status)
			}
			makeDue := func() {
				t.Helper()
				if err := ts.db.UpdateNextRefresh(ctx, sub.ID, time.Now().Add(-time.Minute)); err != nil {
					t.Fatal(err)
				}
			}
			makeDue()
			if tc.readFails {
				unavailable = true
				c.tick(ctx)
				unavailable = false
				makeDue()
			}

			sub.Status = statusActive
			c.tick(ctx)
			c.tick(ctx)
			got := load()
			if n := countLicenseIssuances(t, ts.db, sub.ID); n != 1 || sends.Load() != 2 {
				t.Fatalf("got %d issuances and %d sends, want one issuance and two attempts", n, sends.Load())
			}
			if got.Status != statusActive || got.LastLicenseID != issued.LastLicenseID || got.LastDeliveryStatus != tc.wantDelivery {
				t.Fatalf("unexpected recovered row: status %q delivery %q", got.Status, got.LastDeliveryStatus)
			}
			if !got.NextRefreshAt.Equal(*issued.NextRefreshAt) {
				t.Fatalf("renewal date %v, want %v", got.NextRefreshAt, issued.NextRefreshAt)
			}
		})
	}
}

// A webhook can renew the row while a past_due read is failing. Requeueing that
// failed read must not pull the new license's renewal date forward.
func TestFailedIntermediateReadKeepsConcurrentRenewal(t *testing.T) {
	c, ts := newTestCron(t)
	ctx := t.Context()
	ent := testEntitlement(testSubscriptionID)
	past := time.Now().UTC().Add(-time.Hour)
	ent.Status, ent.NextRefreshAt = "past_due", &past
	if err := ts.db.Upsert(ctx, ent); err != nil {
		t.Fatal(err)
	}
	var renewed *Entitlement
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := ts.handler.processSubscription(ctx, testActiveSubscription(testProductID, tierPro)); err != nil {
			t.Error(err)
		}
		row, err := ts.db.GetBySubscriptionID(ctx, testSubscriptionID)
		if err != nil {
			t.Error(err)
		}
		renewed = row
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer mock.Close()
	ts.handler.polar.baseURL = mock.URL
	if err := c.refreshOne(ctx, ent); err == nil {
		t.Fatal("expected provider error")
	}
	if renewed == nil || renewed.NextRefreshAt == nil || !renewed.NextRefreshAt.After(time.Now()) {
		t.Fatal("concurrent webhook did not schedule a future renewal")
	}
	got, err := ts.db.GetBySubscriptionID(ctx, testSubscriptionID)
	if err != nil || got == nil || got.NextRefreshAt == nil || got.LastLicenseID != renewed.LastLicenseID || !got.NextRefreshAt.Equal(*renewed.NextRefreshAt) {
		t.Fatalf("failed read replaced the concurrent renewal schedule: %v", err)
	}
}

func TestIntermediatePollLimitsAndPriority(t *testing.T) {
	_, ts := newTestCron(t)
	now := time.Now().UTC()
	for _, status := range []string{"past_due", "trialing", "unknown_intermediate"} {
		ent := &Entitlement{Status: status, CreatedAt: now.Add(-48 * time.Hour)}
		if delay := nextIntermediatePoll(ent, now).Sub(now); delay != 30*time.Minute {
			t.Fatalf("%s delay: %v", status, delay)
		}
		ent.CreatedAt = now
		if delay := nextIntermediatePoll(ent, now).Sub(now); delay != cronCheckInterval {
			t.Fatalf("%s initial delay: %v", status, delay)
		}
	}
	for i, status := range []string{"past_due", statusActive, statusActive} {
		ent := testEntitlement(fmt.Sprintf("work-%d", i))
		due := now.Add(time.Duration(i-2) * time.Hour)
		ent.Status, ent.NextRefreshAt = status, &due
		if i == 2 {
			ent.LastDeliveryStatus = cronFailed
			due = now.Add(time.Hour)
		}
		if err := ts.db.Upsert(t.Context(), ent); err != nil {
			t.Fatal(err)
		}
	}
	work, err := ts.db.listRefreshWork(t.Context(), now, true)
	if err != nil || len(work) != 3 || work[0].SubscriptionID != "work-1" || work[1].SubscriptionID != "work-2" || work[2].SubscriptionID != "work-0" {
		t.Fatalf("expected renewal, retry, poll: %v", err)
	}
}

func TestOverduePassYieldsIntermediateBacklog(t *testing.T) {
	for _, crossing := range []bool{false, true} {
		t.Run(fmt.Sprintf("crossing=%t", crossing), func(t *testing.T) { testIntermediateBudget(t, crossing) })
	}
}

func testIntermediateBudget(t *testing.T, crossing bool) {
	t.Helper()
	c, ts := newTestCron(t)
	ctx := t.Context()
	start := time.Now().Add(-2 * cronCheckInterval)
	for i, id := range []string{"poll1", "poll2", "renewal", "later"} {
		ent := testEntitlement(id)
		due := start.Add(time.Duration(i-2) * time.Minute)
		ent.NextRefreshAt = &due
		if i < 2 {
			ent.Status = "past_due"
		}
		if err := ts.db.Upsert(ctx, ent); err != nil {
			t.Fatal(err)
		}
	}
	reads := make(chan string, 8)
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/v1/subscriptions/")
		reads <- id
		_, _ = fmt.Fprintf(w, `{"id":%q,"status":"canceled"}`, id)
	}))
	defer mock.Close()
	ts.handler.polar.baseURL = mock.URL
	// In one case renewals consumed the budget. In the other case
	// the first intermediate read crosses the deadline.
	c.tickWithClock(ctx, func() time.Time {
		if len(reads) == 0 || (crossing && len(reads) == 1) {
			return start
		}
		return start.Add(cronCheckInterval)
	})
	if len(reads) != 2 || <-reads != "renewal" || <-reads != "poll1" {
		t.Fatal("overdue pass did not yield after one intermediate check")
	}
	c.tick(ctx)
	if len(reads) != 2 || <-reads != "later" || <-reads != "poll2" {
		t.Fatal("newly due renewal did not precede the remaining poll")
	}
}
