//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package licenseservice

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
)

// Polar webhook event types we handle.
const (
	EventSubscriptionCreated  = "subscription.created"
	EventSubscriptionUpdated  = "subscription.updated"
	EventSubscriptionActive   = "subscription.active"
	EventSubscriptionRevoked  = "subscription.revoked"
	EventSubscriptionCanceled = "subscription.canceled"
	EventOrderCreated         = "order.created"
	// EventOrderPaid is the reliable fulfillment event for one-time purchases.
	// order.created may fire before payment settles, so eval tokens mint on
	// order.paid, never on order.created.
	EventOrderPaid = "order.paid"
	// EventOrderRefunded fires for full or partial refunds of an order.
	EventOrderRefunded = "order.refunded"
	// EventOrderUpdated fires on order state changes (including refund-state
	// transitions); handled defensively alongside order.refunded.
	EventOrderUpdated = "order.updated"
)

// PolarWebhookEvent is the top-level envelope for all Polar webhook deliveries.
type PolarWebhookEvent struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

// PolarSubscription represents the subscription object returned by Polar's API
// and embedded in webhook event payloads.
type PolarSubscription struct {
	ID                string    `json:"id"`
	Status            string    `json:"status"`
	CustomerEmail     string    `json:"customer_email"`
	ProductID         string    `json:"product_id"`
	ProductName       string    `json:"product_name"`
	CurrentPeriodEnd  time.Time `json:"current_period_end"`
	RecurringInterval string    `json:"recurring_interval"` // "month" or "year"
	AmountCents       int       `json:"amount"`             // recurring price in minor units when returned by Polar
	Currency          string    `json:"currency"`           // ISO 4217, lowercase (e.g. "usd")

	// Customer metadata (may contain org name).
	Customer struct {
		Email    string                `json:"email"`
		Metadata polarCustomerMetadata `json:"metadata"`
	} `json:"customer"`

	// Product metadata (must contain tier info).
	Product struct {
		ID       string        `json:"id"`
		Name     string        `json:"name"`
		Metadata polarMetadata `json:"metadata"`
	} `json:"product"`
}

// PolarClient handles communication with the Polar API.
type PolarClient struct {
	apiToken   string
	baseURL    string
	apiVersion string
	client     *http.Client

	lastProviderSuccessMu sync.RWMutex
	lastProviderSuccess   time.Time
	// providerAttempted records that a provider read has been ATTEMPTED,
	// separately from whether one has SUCCEEDED. Readiness cannot tell those
	// apart from the success timestamp alone: a failed read leaves it zero,
	// which reads identically to a service that has not called the provider
	// yet, and answering "ready" there sends traffic to an instance whose
	// provider is unreachable.
	providerAttempted bool
}

const polarRequestTimeout = 15 * time.Second

var errInvalidProbeResponse = errors.New("invalid Polar subscription page")

// NewPolarClient creates a Polar API client with the given token, base URL, and
// dated API version. The version is sent as the Polar-Version header on every
// request so a quarterly Polar release cannot change the response contract
// under a running deployment.
func NewPolarClient(apiToken, baseURL, apiVersion string) *PolarClient {
	return &PolarClient{
		apiToken:   apiToken,
		baseURL:    baseURL,
		apiVersion: apiVersion,
		client: &http.Client{
			Timeout: polarRequestTimeout,
		},
	}
}

// polarStatusError carries the status of a non-200 response, so a caller can
// report it without logging the response body held in the message.
type polarStatusError struct {
	code int
	error
}

// getJSON performs an authenticated GET against a Polar API path and decodes the
// JSON response into out. It is the shared fetch/read/status/decode flow for
// GetSubscription and GetOrder, so their behavior (auth header, body cap, status
// handling) cannot drift apart. label is used in error messages.
func (p *PolarClient) getJSON(ctx context.Context, path, label string, out any) error {
	// Mark the attempt before anything can fail, so every failure path below
	// is covered without each one having to remember.
	p.lastProviderSuccessMu.Lock()
	p.providerAttempted = true
	p.lastProviderSuccessMu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.baseURL+path, nil)
	if err != nil {
		return fmt.Errorf("create %s request: %w", label, err)
	}
	req.Header.Set("Authorization", "Bearer "+p.apiToken)
	req.Header.Set("Accept", "application/json")
	// Pin the response contract. Without this header Polar serves whatever
	// version is Current, which rolls forward every quarter.
	if p.apiVersion != "" {
		req.Header.Set("Polar-Version", p.apiVersion)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch %s: %w", label, err)
	}
	defer func() { _ = resp.Body.Close() }()

	// A failed probe needs only the status. Do not read or log the error body.
	page, probing := out.(*probePage)
	if probing && resp.StatusCode != http.StatusOK {
		return &polarStatusError{resp.StatusCode, fmt.Errorf("polar probe returned %d", resp.StatusCode)}
	}
	// Cap response body to prevent memory exhaustion from malformed responses.
	// 1 MiB is generous for a single subscription/order JSON object.
	const maxResponseBody = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil {
		return fmt.Errorf("read %s response: %w", label, err)
	}
	if len(body) > maxResponseBody {
		if probing {
			return errInvalidProbeResponse
		}
		return fmt.Errorf("read %s response: exceeds %d bytes", label, maxResponseBody)
	}
	if resp.StatusCode != http.StatusOK {
		// Polar answers a retired or unrecognized Polar-Version with 404, which
		// is otherwise indistinguishable from "this subscription does not
		// exist". Name the pin in the error so the operator has a control to
		// reach for; POLAR_API_VERSION is the knob that changes it.
		if resp.StatusCode == http.StatusNotFound && p.apiVersion != "" {
			return &polarStatusError{resp.StatusCode, fmt.Errorf("polar API returned 404 for %s (pinned to API version %s via POLAR_API_VERSION; a retired version returns 404 for every request): %s",
				label, p.apiVersion, string(body))}
		}
		return &polarStatusError{resp.StatusCode, fmt.Errorf("polar API returned %d for %s: %s", resp.StatusCode, label, string(body))}
	}
	if err := decodeVendorJSON(body, out); err != nil {
		if probing {
			return errInvalidProbeResponse
		}
		return fmt.Errorf("parse %s response: %w", label, err)
	}
	if probing && !page.valid() {
		return errInvalidProbeResponse
	}
	return nil
}

// Call only after the resource-specific checks have also succeeded.
func (p *PolarClient) recordProviderSuccess() {
	p.lastProviderSuccessMu.Lock()
	p.lastProviderSuccess = time.Now().UTC()
	p.lastProviderSuccessMu.Unlock()
}

// LastProviderSuccess returns the time of the most recent validated
// Polar API read. A zero time means no provider call has succeeded yet.
func (p *PolarClient) LastProviderSuccess() time.Time {
	p.lastProviderSuccessMu.RLock()
	defer p.lastProviderSuccessMu.RUnlock()
	return p.lastProviderSuccess
}

// ProviderAttempted reports whether a provider read has been attempted at all.
// Paired with LastProviderSuccess it separates "not called yet", which is the
// startup grace, from "called and failed", which is not ready.
func (p *PolarClient) ProviderAttempted() bool {
	p.lastProviderSuccessMu.RLock()
	defer p.lastProviderSuccessMu.RUnlock()
	return p.providerAttempted
}

// GetSubscription fetches the current state of a subscription from Polar's API.
// This is the source of truth: we always re-fetch after receiving a webhook
// rather than trusting webhook payload data alone.
func (p *PolarClient) GetSubscription(ctx context.Context, subscriptionID string) (*PolarSubscription, error) {
	var sub PolarSubscription
	if err := p.getJSON(ctx, "/v1/subscriptions/"+subscriptionID, "subscription "+subscriptionID, &sub); err != nil {
		return nil, err
	}
	if sub.ID == "" || sub.ID != subscriptionID {
		return nil, errors.New("subscription ID does not match request")
	}
	if strings.TrimSpace(sub.Status) == "" {
		return nil, errors.New("missing subscription status")
	}
	p.recordProviderSuccess()
	return &sub, nil
}

// GetOrder fetches the current state of an order from Polar's API. Like
// GetSubscription, this is the source of truth: eval fulfillment re-fetches the
// order after a webhook rather than trusting the (spoofable, possibly-stale)
// webhook payload for paid/refund state and amounts.
func (p *PolarClient) GetOrder(ctx context.Context, orderID string) (*PolarOrder, error) {
	var order PolarOrder
	if err := p.getJSON(ctx, "/v1/orders/"+orderID, "order "+orderID, &order); err != nil {
		return nil, err
	}
	if order.ID == "" {
		return nil, fmt.Errorf("order ID is empty in API response for %s", orderID)
	}
	if order.ID != orderID {
		return nil, errors.New("order ID does not match request")
	}
	p.recordProviderSuccess()
	return &order, nil
}

// webhookTimestampTolerance is the maximum age (or future drift) allowed
// for a webhook timestamp. Prevents replay of captured webhook deliveries.
const webhookTimestampTolerance = 5 * time.Minute

// ValidateWebhookSignature verifies a Standard Webhooks signature on a
// Polar webhook delivery. Polar uses the Standard Webhooks specification:
//   - webhook-id: unique message identifier
//   - webhook-timestamp: Unix timestamp (seconds)
//   - webhook-signature: "v1,<base64-hmac>" (space-separated if multiple)
//
// The signed content is "{msg_id}.{timestamp}.{body}". Standard Webhooks
// secrets have a "whsec_" prefix with base64-encoded key material. Polar
// secrets (prefixed "polar_whs_") use the full secret string as raw HMAC
// key bytes - no prefix stripping, no base64 decoding.
func ValidateWebhookSignature(body []byte, msgID, timestamp, signatureHeader, secret string) error {
	if msgID == "" {
		return fmt.Errorf("missing webhook-id header")
	}
	if timestamp == "" {
		return fmt.Errorf("missing webhook-timestamp header")
	}
	if signatureHeader == "" {
		return fmt.Errorf("missing webhook-signature header")
	}

	// Verify timestamp is within tolerance to prevent replay attacks.
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return fmt.Errorf("parse webhook timestamp: %w", err)
	}
	msgTime := time.Unix(ts, 0)
	if time.Since(msgTime).Abs() > webhookTimestampTolerance {
		return fmt.Errorf("webhook timestamp outside %s tolerance", webhookTimestampTolerance)
	}

	// Derive the HMAC key from the webhook secret.
	//
	// Standard Webhooks (whsec_ prefix): strip prefix, base64 decode
	// the remainder to get the raw key bytes.
	//
	// Polar (polar_whs_ prefix or other): use the ENTIRE secret string
	// as raw HMAC key bytes. Polar does NOT follow Standard Webhooks
	// key derivation despite using the same signing envelope. Confirmed
	// empirically - no prefix stripping, no base64 decoding.
	var secretBytes []byte
	if strings.HasPrefix(secret, "whsec_") {
		decoded, err := base64.StdEncoding.DecodeString(secret[6:])
		if err != nil {
			return fmt.Errorf("decode webhook secret: %w", err)
		}
		secretBytes = decoded
	} else {
		secretBytes = []byte(secret)
	}

	// Construct the signed content per Standard Webhooks spec.
	signedContent := msgID + "." + timestamp + "." + string(body)

	// Compute expected HMAC-SHA256.
	mac := hmac.New(sha256.New, secretBytes)
	mac.Write([]byte(signedContent))
	expectedSig := mac.Sum(nil)

	// Check each signature in the header (space-separated, "v1,<base64>").
	for _, part := range strings.Split(signatureHeader, " ") {
		if !strings.HasPrefix(part, "v1,") {
			continue
		}
		sigBytes, err := base64.StdEncoding.DecodeString(part[3:])
		if err != nil {
			continue // skip malformed signature entries
		}
		if hmac.Equal(sigBytes, expectedSig) {
			return nil
		}
	}

	return fmt.Errorf("webhook signature mismatch")
}

// ParseWebhookEvent parses the raw body into a PolarWebhookEvent.
func ParseWebhookEvent(body []byte) (*PolarWebhookEvent, error) {
	var event PolarWebhookEvent
	if err := decodeVendorJSON(body, &event); err != nil {
		return nil, fmt.Errorf("parse webhook event: %w", err)
	}
	if event.Type == "" {
		return nil, fmt.Errorf("webhook event missing type field")
	}
	return &event, nil
}

// ExtractSubscriptionID pulls the subscription ID from the webhook event
// data payload. Works for subscription.* event types.
func ExtractSubscriptionID(data json.RawMessage) (string, error) {
	var partial struct {
		ID string `json:"id"`
	}
	if err := decodeVendorJSON(data, &partial); err != nil {
		return "", fmt.Errorf("extract subscription ID from event data: %w", err)
	}
	if partial.ID == "" {
		return "", fmt.Errorf("subscription ID is empty in event data")
	}
	return partial.ID, nil
}

// PolarOrder represents an order object from Polar's order.created webhook.
// Used for one-time purchases (e.g., trial tier).
type PolarOrder struct {
	refundTierError error  // Only set by the refund reader. Never used to grant a license.
	ID              string `json:"id"`
	BillingReason   string `json:"billing_reason"` // "purchase", "subscription_create", "subscription_cycle", "subscription_update"

	// Payment + refund state. Eval fulfillment trusts these only after a
	// re-fetch from the Polar API (the webhook body is not authoritative).
	Status         string `json:"status"`          // "paid", "refunded", "partially_refunded", …
	Paid           bool   `json:"paid"`            // true once payment has settled
	TotalAmount    int    `json:"total_amount"`    // gross total incl. tax in minor units (cents); used for refund accounting
	NetAmount      int    `json:"net_amount"`      // amount excl. tax in minor units (cents); the configured product price, tax-invariant
	RefundedAmount int    `json:"refunded_amount"` // refunded so far in minor units (cents)
	Currency       string `json:"currency"`        // ISO 4217, lowercase (e.g. "usd")

	Customer struct {
		Email    string                `json:"email"`
		Metadata polarCustomerMetadata `json:"metadata"`
	} `json:"customer"`

	Product struct {
		ID       string        `json:"id"`
		Name     string        `json:"name"`
		Metadata polarMetadata `json:"metadata"`
	} `json:"product"`
}

// extractOrderData unmarshals the webhook event data into a PolarOrder.
func extractOrderData(data json.RawMessage) (*PolarOrder, error) {
	// Only routing fields are needed before the authoritative GetOrder.
	var snapshot struct {
		ID            string `json:"id"`
		Status        string `json:"status"`
		BillingReason string `json:"billing_reason"`
		Product       struct {
			Metadata map[string]any `json:"metadata"`
		} `json:"product"`
	}
	if err := decodeVendorJSON(data, &snapshot); err != nil {
		return nil, fmt.Errorf("parse order data: %w", err)
	}
	order := PolarOrder{ID: snapshot.ID, Status: snapshot.Status, BillingReason: snapshot.BillingReason}
	if tier, ok := snapshot.Product.Metadata["pipelock_tier"].(string); ok {
		order.Product.Metadata = polarMetadata{"pipelock_tier": tier}
	}
	if order.ID == "" {
		return nil, fmt.Errorf("order ID is empty in event data")
	}
	return &order, nil
}

func decodeVendorJSON(data []byte, out any) error {
	if err := jsonscan.RejectDuplicateFields(data, out); err != nil {
		return err
	}
	err := json.Unmarshal(data, out)
	// A terminal subscription can be revoked from its stored entitlement.
	// Never use partially decoded product data or relax checks on active grants.
	if sub, ok := out.(*PolarSubscription); ok && errors.Is(err, errLicensingMetadata) {
		var terminal struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		}
		if json.Unmarshal(data, &terminal) == nil && terminal.ID != "" && isTerminalSubscriptionStatus(terminal.Status) {
			*sub = PolarSubscription{ID: terminal.ID, Status: terminal.Status}
			return nil
		}
	}
	return err
}

var errLicensingMetadata = errors.New("invalid licensing metadata")

// polarMetadata keeps strings used by licensing. Polar also allows numbers
// and booleans on unrelated keys. Preserve support for unrelated nulls
// on refund and cancellation events. Never coerce licensing values.
type polarMetadata map[string]string

type polarCustomerMetadata map[string]string

func (m *polarCustomerMetadata) UnmarshalJSON(data []byte) error {
	return decodeMetadata(data, "org", (*map[string]string)(m))
}

func (m *polarMetadata) UnmarshalJSON(data []byte) error {
	return decodeMetadata(data, "pipelock_tier", (*map[string]string)(m))
}

// Only the product tier and customer org have licensing semantics.
func decodeMetadata(data []byte, field string, m *map[string]string) error {
	var values map[string]any
	if err := json.Unmarshal(data, &values); err != nil {
		return err
	}
	out := make(map[string]string, len(values))
	for key, v := range values {
		switch val := v.(type) {
		case string:
			out[key] = val
		case nil:
			// An optional org historically decoded as empty. A tier is required.
			if key == field && field == "pipelock_tier" {
				return fmt.Errorf("%w: expected string for %s", errLicensingMetadata, key)
			}
		case bool, float64:
			if key == field {
				return fmt.Errorf("%w: expected string for %s", errLicensingMetadata, key)
			}
		default:
			if key == field {
				return fmt.Errorf("%w: unsupported value for %s", errLicensingMetadata, key)
			}
			return fmt.Errorf("invalid Polar metadata value")
		}
	}
	*m = out
	return nil
}

// Decode only the page shape and ID. Never retain customer details.
type probePage struct {
	Items []struct {
		ID string `json:"id"`
	} `json:"items"`
	Pagination struct {
		Total   *int `json:"total_count"`
		MaxPage *int `json:"max_page"`
	} `json:"pagination"`
}

func (p *probePage) valid() bool {
	total, maxPage := p.Pagination.Total, p.Pagination.MaxPage
	if total == nil || maxPage == nil || *total < 0 || *maxPage < 0 || p.Items == nil {
		return false
	}
	if *total == 0 {
		return len(p.Items) == 0
	}
	return len(p.Items) == 1 && p.Items[0].ID != "" && *maxPage > 0
}

func (p *PolarClient) probe(ctx context.Context) error {
	if err := p.getJSON(ctx, "/v1/subscriptions/?limit=1", "readiness", &probePage{}); err != nil {
		return err
	}
	p.recordProviderSuccess()
	return nil
}

// getRefundOrder reads only the fields used to identify and record a refund.
// A null org or tier cannot block revocation of a stored license. This view
// must never be used to grant one. Fulfillment uses GetOrder.
func (p *PolarClient) getRefundOrder(ctx context.Context, id string) (*PolarOrder, error) {
	var r struct {
		ID       string `json:"id"`
		Status   string `json:"status"`
		Paid     bool   `json:"paid"`
		Total    int    `json:"total_amount"`
		Refunded int    `json:"refunded_amount"`
		Currency string `json:"currency"`
		Customer struct {
			Email string `json:"email"`
		} `json:"customer"`
		Product struct {
			ID       string                     `json:"id"`
			Metadata map[string]json.RawMessage `json:"metadata"`
		} `json:"product"`
	}
	if err := p.getJSON(ctx, "/v1/orders/"+id, "order "+id, &r); err != nil {
		return nil, err
	}
	if r.ID != id || id == "" {
		return nil, errors.New("refund order ID does not match request")
	}
	o := &PolarOrder{ID: r.ID, Status: r.Status, Paid: r.Paid, TotalAmount: r.Total, RefundedAmount: r.Refunded, Currency: r.Currency}
	o.Customer.Email = r.Customer.Email
	o.Product.ID = r.Product.ID
	// Metadata names are case-sensitive, unlike JSON struct fields.
	if raw, ok := r.Product.Metadata["pipelock_tier"]; ok {
		var tier string
		if err := json.Unmarshal(raw, &tier); err != nil {
			if classifyRefund(o) == refundStateNone {
				return nil, fmt.Errorf("refund tier: %w", err)
			}
			// The stored order can still identify the license. Do not count
			// this incomplete response as a successful readiness check.
			o.refundTierError = fmt.Errorf("refund tier: %w", err)
			return o, nil
		}
		o.Product.Metadata = polarMetadata{"pipelock_tier": tier}
	}
	p.recordProviderSuccess()
	return o, nil
}
