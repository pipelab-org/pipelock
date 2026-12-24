// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/proxy"
)

func configureResponseMemory(out io.Writer) {
	limit := debug.SetMemoryLimit(-1)
	source := "GOMEMLIMIT"
	if !memoryLimitChosen() && runtime.GOOS == "linux" {
		if data, err := os.ReadFile("/proc/self/cgroup"); err == nil {
			mounts, _ := os.ReadFile("/proc/self/mountinfo")
			if hard := cgroupMemory(string(data), string(mounts), "/sys/fs/cgroup"); hard > 0 {
				limit = hard - memoryHeadroom(hard)
				debug.SetMemoryLimit(limit)
				source = "cgroup memory limit less headroom"
			}
		}
	}
	if limit == math.MaxInt64 {
		return
	}
	proxy.SetResponseMemoryLimit(limit)
	_, _ = fmt.Fprintf(out, "Go memory limit: %d bytes (%s)\n", limit, source)
}

// memoryLimitChosen reports whether the operator set GOMEMLIMIT, including to
// "off". Go treats an empty value as unset.
func memoryLimitChosen() bool {
	return os.Getenv("GOMEMLIMIT") != ""
}

// memoryHeadroom is what a cgroup needs beyond the Go heap.
// https://go.dev/doc/gc-guide recommends 5-10%. The cgroup is also charged for
// kernel socket buffers, which don't shrink with the limit: downloads waiting
// their turn held about 30 MiB of them under load.
func memoryHeadroom(hard int64) int64 {
	return max(hard/10, min(64<<20, hard/4))
}

// cgroupMemory returns the smallest limit on the process's cgroup and the
// parents visible under root, or 0 if there is none.
func cgroupMemory(membership, mounts, root string) int64 {
	var smallest int64
	for line := range strings.Lines(membership) {
		fields := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(fields) != 3 {
			continue
		}
		base, name := root, "memory.max"
		if fields[1] != "" {
			if !strings.Contains(","+fields[1]+",", ",memory,") {
				continue
			}
			base, name = filepath.Join(root, "memory"), "memory.limit_in_bytes"
		}
		for dir := filepath.Join(base, filepath.Clean("/"+belowMount(fields[2], mounts, base))); ; dir = filepath.Dir(dir) {
			data, err := os.ReadFile(filepath.Clean(filepath.Join(dir, name)))
			if err == nil {
				v, e := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
				if e == nil && v > 0 && v < math.MaxInt64-(1<<20) && (smallest == 0 || v < smallest) {
					smallest = v
				}
			}
			if dir == base {
				break
			}
		}
	}
	return smallest
}

// belowMount returns where group sits under mountPoint. Membership is given
// from the top of the hierarchy, but a container may mount only part of it.
func belowMount(group, mounts, mountPoint string) string {
	top := "/"
	for line := range strings.Lines(mounts) {
		// https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html:
		// field 4 is the mount's root, field 5 its mount point. The kernel writes
		// space, tab, newline and backslash there as octal escapes.
		if fields := strings.Fields(line); len(fields) > 4 && fields[4] == mountPoint {
			top = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(fields[3])
		}
	}
	if below, ok := strings.CutPrefix(group+"/", strings.TrimSuffix(top, "/")+"/"); ok {
		return below
	}
	return group
}
