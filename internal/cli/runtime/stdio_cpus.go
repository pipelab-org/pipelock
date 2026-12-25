// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"os"
	"runtime"
)

// stdioProxyCPUs is how many CPUs a proxy with one client uses at once. On a
// 32-thread machine, tool results of 4 to 250 KB took as long to scan with 4 as
// with all of them.
const stdioProxyCPUs = 4

// limitStdioProxyCPUs keeps a proxy with one client from starting a thread for
// each CPU of a large machine. Go keeps threads it no longer needs, and they
// count against the per-user task limit: a hundred idle proxies held thousands.
// Threads that Go started before the command ran stay. A GOMAXPROCS the operator
// set wins. Call restore when the proxy ends.
func limitStdioProxyCPUs() (restore func()) {
	available := runtime.GOMAXPROCS(0)
	if os.Getenv("GOMAXPROCS") != "" || available <= stdioProxyCPUs {
		return func() {}
	}
	runtime.GOMAXPROCS(stdioProxyCPUs)
	return func() { runtime.GOMAXPROCS(available) }
}
