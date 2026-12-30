// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package contain

import "errors"

// The host preflight rejects managed installation outside Linux.
func readPersonalProxy(string) (personalProxy, error) {
	return personalProxy{}, errors.New("personal systemd services require Linux")
}

func personalListeners(int, int) []string { return nil }
