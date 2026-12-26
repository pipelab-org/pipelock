// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris || windows)

package setup

import "errors"

func lockPiDirectory(string) (func(), error) {
	return nil, errors.ErrUnsupported
}
