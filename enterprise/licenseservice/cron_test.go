//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package licenseservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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
		_, _ = w.Write([]byte("private-body"))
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
