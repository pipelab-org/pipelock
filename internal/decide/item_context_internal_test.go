// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package decide

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/checker"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

// The absent reason says what Pipelock actually knows: no path named, or an
// input it couldn't read.
func TestHookToolInputContextAbsentReasons(t *testing.T) {
	for _, tc := range []struct{ name, input, kind, role string }{
		{"path", `{"file_path":"docs/guide.md"}`, "doc", "docs"},
		{"no_path_key", `{"command":"ls"}`, checker.AbsentNoPath, checker.AbsentNoPath},
		{"empty_path", `{"file_path":""}`, checker.AbsentNoPath, checker.AbsentNoPath},
		{"malformed_json", `{"file_path":`, checker.AbsentUnparseable, checker.AbsentUnparseable},
		{"non_string_path", `{"file_path":42}`, checker.AbsentUnparseable, checker.AbsentUnparseable},
		{"null_path", `{"file_path":null}`, checker.AbsentUnparseable, checker.AbsentUnparseable},
		{"null_path_before_valid_key", `{"file_path":null,"path":"docs/a.md"}`, checker.AbsentUnparseable, checker.AbsentUnparseable},
		{"top_level_null", `null`, checker.AbsentUnparseable, checker.AbsentUnparseable},
		{"later_key", `{"notebook_path":"examples/demo.ipynb"}`, "other", "examples"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := checker.SurfaceContext(hookToolInputContext(tc.input), config.InjectionSurfaceHookToolInput)
			if len(got) != 2 || got[0].Value != tc.kind || got[1].Value != tc.role {
				t.Fatalf("got %+v, want %s/%s", got, tc.kind, tc.role)
			}
		})
	}
}
