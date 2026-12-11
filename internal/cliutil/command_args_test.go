// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package cliutil

import "testing"

// QuoteCommandArg output is pasted into shells by hook installers and init's
// next steps, so every unsafe character must end up inside quotes.
func TestQuoteCommandArg(t *testing.T) {
	for _, tc := range []struct {
		name, value, goos, want string
	}{
		{name: "safe posix path", value: "/home/user/.config/pipelock/pipelock.yaml", goos: "linux", want: "/home/user/.config/pipelock/pipelock.yaml"},
		{name: "empty posix", value: "", goos: "linux", want: "''"},
		{name: "space", value: "/tmp/first run.yaml", goos: "darwin", want: "'/tmp/first run.yaml'"},
		{name: "single quote", value: "/tmp/it's.yaml", goos: "linux", want: `'/tmp/it'\''s.yaml'`},
		{name: "shell metacharacters", value: "/tmp/$(id);`x`|y&z", goos: "linux", want: "'/tmp/$(id);`x`|y&z'"},
		{name: "windows path", value: `C:\Users\me\pipelock.yaml`, goos: "windows", want: `'C:\Users\me\pipelock.yaml'`},
		{name: "windows single quote", value: `C:\it's`, goos: "windows", want: `'C:\it''s'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := QuoteCommandArg(tc.value, tc.goos); got != tc.want {
				t.Fatalf("QuoteCommandArg(%q, %q) = %s, want %s", tc.value, tc.goos, got, tc.want)
			}
		})
	}
}
