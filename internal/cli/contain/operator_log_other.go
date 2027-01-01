// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package contain

import (
	"errors"
	"os"
)

func singleLogFile(_ os.FileInfo) bool { return false }

func openLogACLTarget(_ string) (*os.File, error) {
	return nil, errors.New("managed log permissions require Linux")
}
