//go:build !linux

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"errors"
	"os"
)

// ReserveFileSpace fails closed where physical reservations are unavailable.
func ReserveFileSpace(*os.File, int64, int64) error { return errors.ErrUnsupported }
func newSpare(string) (*os.File, error)             { return nil, errors.ErrUnsupported }
func linkSpare(*os.File, string) error              { return errors.ErrUnsupported }

// ReleaseReservation is unavailable without physical preallocation.
func ReleaseReservation(*os.File, int64, int64) error { return errors.ErrUnsupported }
