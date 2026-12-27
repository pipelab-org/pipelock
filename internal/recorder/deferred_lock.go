// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package recorder

import "os"

func lockDeferredFile(f *os.File) error { return lockEvidenceAppend(f) }
