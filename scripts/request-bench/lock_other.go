// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package main

import "errors"

func holdLock(string) (func(), error) {
	return nil, errors.New("--lock is only supported on linux")
}
