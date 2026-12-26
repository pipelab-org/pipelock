// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package cli

import "errors"

func newServiceCheck(string) (*serviceCheck, error) {
	return nil, errors.New("--systemd-unit requires Linux and the local system manager")
}
