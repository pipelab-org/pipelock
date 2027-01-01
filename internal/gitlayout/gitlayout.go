// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package gitlayout classifies the contents of a Git directory, so every
// Pipelock check that watches one agrees on what ordinary Git use rewrites.
package gitlayout

import (
	"io/fs"
	"strings"
)

// Volatile reports whether path, relative to a Git directory and
// slash-separated, holds data Git rewrites during ordinary use: objects, refs,
// logs, the index and similar bookkeeping. Hooks, configuration and other files
// that change what Git does are never volatile. Only directories and regular
// files qualify, so a link in the place of one of these is not volatile.
func Volatile(path string, mode fs.FileMode) bool {
	if mode.IsDir() {
		switch path {
		// Git LFS stores content by object ID under lfs/objects.
		// https://github.com/git-lfs/git-lfs/blob/main/docs/spec.md
		case "lfs/objects", "objects/pack", "objects/info/commit-graphs", "refs", "logs", "reftable", "rr-cache":
			return true
		}
		digits, objectShard := strings.CutPrefix(path, "objects/")
		return objectShard && len(digits) == 2 && lowercaseHex(digits)
	}
	if mode.IsRegular() {
		switch path {
		// Git holds objects/maintenance.lock while background maintenance runs,
		// which a commit can start (builtin/gc.c, maintenance_run_tasks).
		case "objects/maintenance.lock":
			return true
		case "HEAD", "index", "packed-refs", "FETCH_HEAD", "ORIG_HEAD", "COMMIT_EDITMSG",
			"MERGE_HEAD", "MERGE_MSG", "MERGE_MODE", "MERGE_RR", "SQUASH_MSG", "AUTO_MERGE",
			"CHERRY_PICK_HEAD", "REVERT_HEAD", "TAG_EDITMSG", "NOTES_EDITMSG", "gc.log", "gc.pid",
			"objects/info/packs", "objects/info/commit-graph", "info/refs":
			return true
		}
		digits, sharedIndex := strings.CutPrefix(path, "sharedindex.")
		return sharedIndex && (len(digits) == 40 || len(digits) == 64) && lowercaseHex(digits)
	}
	return false
}

func lowercaseHex(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool {
		return (r < '0' || r > '9') && (r < 'a' || r > 'f')
	}) == -1
}
