// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package contain

import "errors"

// The host preflight rejects managed installation outside Linux.
func readUserProxy(string) (userProxy, error) {
	return userProxy{}, errors.New("original systemd services require Linux")
}

func userProxyListeners(int, int) []string { return nil }
