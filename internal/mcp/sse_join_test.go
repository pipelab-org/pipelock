// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import "testing"

func TestSSEJoinTextByteParity(t *testing.T) {
	once := sseScanOnce{dlp: []sseDLPSeen{{text: "morning sky"}, {text: "青空の下"}}}
	for _, pair := range [][2]string{{"morning ", "sky"}, {"morning ", "sun"}, {"evening ", "sky"}, {"青空", "の下"}, {"", "青空の下"}, {"", ""}, {"good ", "morning"}} {
		if got, want := once.joinText(pair[0], pair[1]), pair[0]+pair[1]; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}
