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

// ResolveNativeAdmission permits optional legacy work to continue when the
// writer is unavailable. The observer receives the original diagnostic.
func ResolveNativeAdmission(opts EmitOpts, err error, required, v3 bool, observe func(error)) (EmitOpts, error) {
	if err == nil || errors.Is(err, ael.ErrCapacity) {
		return opts, err
	}
	observe(err)
	if !required && !v3 && errors.Is(err, ael.ErrUnavailable) {
		opts.NativeLease, err = ael.WaiveReservation(err)
	}
	return opts, err
}

// NativeAdmissionRefusalText is safe to send to the client.
func NativeAdmissionRefusalText(err error) string {
	if errors.Is(err, ael.ErrCapacity) {
		return ael.ErrCapacity.Error()
	}
	return "pipelock: receipt emission failed"
}
