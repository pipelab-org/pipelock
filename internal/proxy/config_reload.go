// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"time"
)

// ReloadOutcome describes a completed daemon transaction, not offline validity.
// Source hashes identify input bytes; the canonical hash identifies only the
// policy-semantic view. Neither asserts that every candidate setting is live.
type ReloadOutcome struct {
	InstanceID            string         `json:"instance_id"`
	Generation            uint64         `json:"activation_generation"`
	Trigger               string         `json:"trigger"`
	CandidateSourceHash   string         `json:"candidate_source_hash,omitempty"`
	AcceptedSourceHash    string         `json:"last_accepted_source_hash,omitempty"`
	CanonicalPolicyHash   string         `json:"canonical_policy_hash"`
	Verdict               string         `json:"verdict"`
	Reason                string         `json:"reason,omitempty"`
	PendingRestart        bool           `json:"pending_restart"`
	RestartRequiredFields []string       `json:"restart_required_fields"`
	ReloadAvailable       bool           `json:"reload_available"`
	WatcherState          string         `json:"watcher_state"`
	Runtime               *RuntimeStatus `json:"runtime,omitempty"`
}

// RuntimeStatus is a point-in-time observation on the authenticated status
// endpoint only. The enclosing instance and generation identify the runtime.
// A reload transaction or an older daemon may have no such observation.
type RuntimeStatus struct {
	ObservedAt             time.Time             `json:"observed_at"`
	Mode                   string                `json:"mode"`
	Enforce                bool                  `json:"enforce"`
	ForwardProxyEnabled    bool                  `json:"forward_proxy_enabled"`
	WebSocketProxyEnabled  bool                  `json:"websocket_proxy_enabled"`
	TLSInterceptionEnabled bool                  `json:"tls_interception_enabled"`
	KillSwitchActive       bool                  `json:"kill_switch_active"`
	DefaultProfile         *DefaultProfileStatus `json:"default_profile,omitempty"`
	Listeners              []ListenerStatus      `json:"listeners"`
	UnavailableProfiles    []UnavailableProfile  `json:"unavailable_profiles,omitempty"`
}

// DefaultProfileStatus reports the loaded _default policy after inheritance.
// The shared listener can select other policies on a per-request basis.
type DefaultProfileStatus struct {
	Mode    string `json:"mode"`
	Enforce bool   `json:"enforce"`
}

// OmitInconsistentActivity drops only the observations whose wall-clock
// timestamps cannot describe a window. A clock correction must not hide
// the independent reload verdict or the other listeners.
func (r *RuntimeStatus) OmitInconsistentActivity() {
	for i := range r.Listeners {
		a := r.Listeners[i].Activity
		if a == nil {
			continue
		}
		last := a.LastDecision
		if a.Through.Before(a.Since) || a.Through.After(r.ObservedAt) ||
			(last != nil && (last.At.Before(a.Since) || last.At.After(a.Through))) {
			r.Listeners[i].Activity = nil
		}
	}
}

// ListenerStatus separates a configured proxy address from the address last
// bound in this run. A closed listener retains its address for diagnosis.
type ListenerStatus struct {
	Mode         string          `json:"mode,omitempty"`
	Enforce      *bool           `json:"enforce,omitempty"`
	Profile      string          `json:"profile,omitempty"`
	Listen       string          `json:"listen"`
	BoundAddress string          `json:"bound_address,omitempty"`
	State        string          `json:"state"`
	Reason       string          `json:"reason,omitempty"`
	Activity     *ActivityStatus `json:"activity,omitempty"`
}

// UnavailableProfile includes profiles selected by source range alone.
type UnavailableProfile struct {
	Profile string `json:"profile"`
	Reason  string `json:"reason"`
}

// Reload verdicts are shared by the daemon and its operator client.
const (
	ReloadAccepted        = "accepted"
	ReloadUnchanged       = "unchanged"
	ReloadRejected        = "rejected"
	ReloadRestartRequired = "restart_required"
	ReloadUncertain       = "uncertain"
	ReloadUnavailable     = "unavailable"
	ReloadCompensated     = "compensated"
)

// MaxAdminResponseBytes is the largest response body the operator client
// accepts from the admin API. The daemon uses it to keep optional status
// observations from making the reload verdict unreadable.
const MaxAdminResponseBytes = 1 << 20

// SetConfigControl binds daemon-owned operations before serving any listeners.
// A proxy without a runtime controller keeps these endpoints unavailable.
func (h *SessionAPIHandler) SetConfigControl(status, reload func() ReloadOutcome) {
	h.configStatus = status
	h.configReload = reload
}

// HandleConfigStatus returns the same snapshot used by reload completion.
func (h *SessionAPIHandler) HandleConfigStatus(w http.ResponseWriter, r *http.Request) {
	h.handleConfigControl(w, r, http.MethodGet, h.configStatus)
}

// HandleConfigReload reloads only the daemon's configured source. Callers may
// not supply paths, bytes, or query options.
func (h *SessionAPIHandler) HandleConfigReload(w http.ResponseWriter, r *http.Request) {
	h.handleConfigControl(w, r, http.MethodPost, h.configReload)
}

func (h *SessionAPIHandler) handleConfigControl(w http.ResponseWriter, r *http.Request, method string, operation func() ReloadOutcome) {
	if r.Method != method {
		w.Header().Set("Allow", method)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.authenticate(w, r) {
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "config control accepts no query parameters", http.StatusBadRequest)
		return
	}
	if r.Body != nil {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1))
		if err != nil || len(body) != 0 {
			http.Error(w, "config control accepts no request body", http.StatusBadRequest)
			return
		}
	}
	if operation == nil {
		http.Error(w, "daemon config control unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(encodeReloadOutcome(operation()))
}

// encodeReloadOutcome drops the whole optional runtime section when the
// complete report is larger than the operator client accepts. The transaction
// is always sent in full, even if it exceeds that limit by itself.
func encodeReloadOutcome(out ReloadOutcome) []byte {
	var body bytes.Buffer
	_ = json.NewEncoder(&body).Encode(out)
	if body.Len() > MaxAdminResponseBytes && out.Runtime != nil {
		out.Runtime = nil
		body.Reset()
		_ = json.NewEncoder(&body).Encode(out)
	}
	return body.Bytes()
}
