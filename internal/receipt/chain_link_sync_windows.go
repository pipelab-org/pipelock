// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package receipt

import "github.com/luckyPipewrench/pipelock/internal/directorysync"

func syncChainLinkDirectory(dir string) error { return directorysync.Sync(dir) }
