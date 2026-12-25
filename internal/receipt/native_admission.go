// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"errors"

	"github.com/luckyPipewrench/pipelock/internal/ael"
)

// FailReasonAELAdmission counts failed work reservations separately from
// individual native record writes.
const FailReasonAELAdmission = "ael_admission"

// NativeAdmissionError resolves a reservation failure before policy inspection.
// Only an unavailable writer in optional legacy mode permits inspection to
// proceed without a lease. Capacity stops and other admission errors still stop
// the action. The observer receives the original operator diagnostic.
func NativeAdmissionError(err error, required, v3 bool, observe func(error)) error {
	if err == nil || errors.Is(err, ael.ErrCapacity) {
		return err
	}
	observe(err)
	if !required && !v3 && errors.Is(err, ael.ErrUnavailable) {
		return nil
	}
	return err
}

// NativeAdmissionRefusalText is safe to send to the client.
func NativeAdmissionRefusalText(err error) string {
	if errors.Is(err, ael.ErrCapacity) {
		return ael.ErrCapacity.Error()
	}
	return "pipelock: receipt emission failed"
}
